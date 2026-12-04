// Copyright 2025 Keyfactor
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System.Collections.Concurrent;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 1: connection validation and ping run in the toolkit base class's hooks (<c>ValidateAsync</c>,
/// <c>PingAsync</c>). Every test calls the plugin the way the Gateway does, through <see cref="IAnyCAPlugin"/>. The
/// messages and exception types asserted here are what the Gateway receives; where they differ from before, the baseline
/// (section 14, 2026-12-03) lists the difference as Proposed.
/// </summary>
public class ValidatePingTests
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-0123456789";
    private const string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";

    private static Dictionary<string, object> Data(string caId = "", bool? enabled = true, string? key = null)
    {
        var data = new Dictionary<string, object>
        {
            ["LocationId"] = M4Support.Location,
            ["ProjectId"] = M4Support.Project,
            ["CAPool"] = M4Support.Pool,
            ["CAId"] = caId,
        };
        if (enabled != null) data["Enabled"] = enabled.Value;
        if (key != null) data["ServiceAccountKey"] = key;
        return data;
    }

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>An <see cref="IGCPCASClient"/> that counts what the plugin asks of it and can fail the connection check.</summary>
    private sealed class CountingClient : IGCPCASClient
    {
        public int ValidateCalls, EnableCalls;
        public Exception? Failure;
        public List<string> Templates { get; set; } = new();
        public Task ValidateConnection(CancellationToken cancelToken)
        {
            ValidateCalls++;
            return Failure == null ? Task.CompletedTask : Task.FromException(Failure);
        }
        public Task Enable() { EnableCalls++; return Task.CompletedTask; }
        public Task Disable() => Task.CompletedTask;
        public bool IsEnabled() => true;
        public Task<List<string>> GetTemplates(CancellationToken cancelToken) => Task.FromResult(Templates);
        public Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null) => throw new NotSupportedException();
        public Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task RevokeCertificate(string certificateId, Google.Cloud.Security.PrivateCA.V1.RevocationReason reason, CancellationToken cancelToken) => Task.CompletedTask;
    }

    /// <summary>Fake gRPC client for the real <see cref="GCPCASClient"/>: canned pool and CA, or one failure.</summary>
    private sealed class FakeCas : CertificateAuthorityServiceClient
    {
        public CaPool Pool { get; set; } = new() { Tier = CaPool.Types.Tier.Enterprise };
        public CertificateAuthority Ca { get; set; } = EnabledEnterpriseCa("my-ca");
        public Exception? Failure { get; set; }
        public List<string> Calls { get; } = new();

        public override Task<CaPool> GetCaPoolAsync(GetCaPoolRequest request, CallSettings callSettings = null!)
        {
            Calls.Add("GetCaPool " + request.Name);
            return Failure == null ? Task.FromResult(Pool) : Task.FromException<CaPool>(Failure);
        }

        public override Task<CertificateAuthority> GetCertificateAuthorityAsync(GetCertificateAuthorityRequest request, CallSettings callSettings = null!)
        {
            Calls.Add("GetCertificateAuthority " + request.Name);
            return Failure == null ? Task.FromResult(Ca) : Task.FromException<CertificateAuthority>(Failure);
        }
    }

    private static CertificateAuthority EnabledEnterpriseCa(string id) => new()
    {
        State = CertificateAuthority.Types.State.Enabled,
        Tier = CaPool.Types.Tier.Enterprise,
        CertificateAuthorityName = new CertificateAuthorityName(M4Support.Project, M4Support.Location, M4Support.Pool, id),
    };

    /// <summary>A plugin whose clients are the real client over <paramref name="fake"/>, one new client per call of the factory.</summary>
    private static GCPCASCAPlugin PluginOver(FakeCas fake, string caId = "")
        => new() { ClientFactory = _ => new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, caId) };

    // ---- validate: the outcomes ------------------------------------------------------------------------------------------

    [Fact]
    public async Task Validate_PoolLevel_WhenCAIdIsEmpty_ChecksThePool_AndNotACa()
    {
        var fake = new FakeCas();
        IAnyCAPlugin plugin = PluginOver(fake);

        await plugin.ValidateCAConnectionInfo(Data(caId: ""));

        Assert.Equal(new[] { $"GetCaPool projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}" }, fake.Calls);
    }

    [Fact]
    public async Task Validate_CaLevel_ChecksTheCa_AndAcceptsEnabledEnterprise()
    {
        var fake = new FakeCas();
        IAnyCAPlugin plugin = PluginOver(fake, "my-ca");

        await plugin.ValidateCAConnectionInfo(Data(caId: "my-ca"));

        Assert.Equal(new[] { $"GetCertificateAuthority projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}/certificateAuthorities/my-ca" }, fake.Calls);
    }

    [Fact]
    public async Task Validate_EnabledCa_ThroughTheInjectedClient_EnablesItAndChecksOnce()
    {
        var client = new CountingClient();
        IAnyCAPlugin plugin = new GCPCASCAPlugin(client);

        await plugin.ValidateCAConnectionInfo(Data());

        Assert.Equal(1, client.ValidateCalls);
        Assert.Equal(1, client.EnableCalls);
    }

    [Fact]
    public async Task Validate_PoolInWrongTier_GatewayReceivesAPlainException_WithTheOldMessage()
    {
        var fake = new FakeCas { Pool = new CaPool { Tier = CaPool.Types.Tier.Devops } };
        IAnyCAPlugin plugin = PluginOver(fake);

        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => plugin.ValidateCAConnectionInfo(Data()));

        Assert.Equal(typeof(Exception), ex.GetType());   // not CaBusinessException: the base class passes it on untouched
        Assert.Equal($"CA Pool {M4Support.Pool} is in Tier Devops, expected Enterprise.", ex.Message);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task Validate_CaNotEnabled_GatewayReceivesAPlainException_WithTheOldMessage()
    {
        var ca = EnabledEnterpriseCa("my-ca");
        ca.State = CertificateAuthority.Types.State.Disabled;
        IAnyCAPlugin plugin = PluginOver(new FakeCas { Ca = ca }, "my-ca");

        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => plugin.ValidateCAConnectionInfo(Data("my-ca")));

        Assert.Equal(typeof(Exception), ex.GetType());
        Assert.Equal("CA my-ca is in state Disabled. Expected Enabled.", ex.Message);
    }

    [Fact]
    public async Task Validate_CaInWrongTier_GatewayReceivesAPlainException_WithTheOldMessage()
    {
        var ca = EnabledEnterpriseCa("my-ca");
        ca.Tier = CaPool.Types.Tier.Devops;
        IAnyCAPlugin plugin = PluginOver(new FakeCas { Ca = ca }, "my-ca");

        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => plugin.ValidateCAConnectionInfo(Data("my-ca")));

        Assert.Equal(typeof(Exception), ex.GetType());
        Assert.Equal("CA my-ca is in tier Devops. Only Enterprise tier is supported.", ex.Message);
    }

    [Fact]
    public async Task Validate_GoogleRpcFailure_ReachesTheGatewayAsTheSameRpcException()
    {
        var failure = new RpcException(new Status(StatusCode.PermissionDenied, "caller lacks privateca.caPools.get"));
        IAnyCAPlugin plugin = PluginOver(new FakeCas { Failure = failure });

        RpcException ex = await Assert.ThrowsAsync<RpcException>(() => plugin.ValidateCAConnectionInfo(Data()));

        Assert.Same(failure, ex);
    }

    [Fact]
    public async Task Validate_DisabledCa_Completes_BuildsNoClient_AndChecksNothing()
    {
        int built = 0;
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => { built++; return new CountingClient(); } };

        // Required fields empty as well: a disabled CA is not checked for them, as before.
        await ((IAnyCAPlugin)plugin).ValidateCAConnectionInfo(new Dictionary<string, object> { ["Enabled"] = false });

        Assert.Equal(0, built);
    }

    [Fact]
    public async Task Validate_EnabledCa_MissingRequired_IsAFaultedTask_NotASynchronousThrow_Proposed()
    {
        // Before M5 run 1 this threw ArgumentException synchronously (baseline D22). The base class now returns a task that
        // faults with CaConfigurationException; the message, naming the missing fields, is the same sentence.
        IAnyCAPlugin plugin = new GCPCASCAPlugin(new CountingClient());

        Task? returned = null;
        Exception? thrown = Record.Exception(() => { returned = plugin.ValidateCAConnectionInfo(new Dictionary<string, object>()); });
        Assert.Null(thrown);
        Assert.NotNull(returned);

        CaConfigurationException ex = await Assert.ThrowsAsync<CaConfigurationException>(() => returned!);
        Assert.Equal("The following required fields are missing or empty: LocationId, ProjectId, CAPool", ex.Message);
    }

    [Fact]
    public async Task Validate_MalformedEnabled_IsRefused_NamingTheSetting()
    {
        IAnyCAPlugin plugin = new GCPCASCAPlugin(new CountingClient());

        CaConfigurationException ex = await Assert.ThrowsAsync<CaConfigurationException>(() => plugin.ValidateCAConnectionInfo(new Dictionary<string, object>
        {
            ["LocationId"] = "l", ["ProjectId"] = "p", ["CAPool"] = "c", ["Enabled"] = "maybe",
        }));

        Assert.Contains("Enabled", ex.Message);
    }

    // ---- validate no longer replaces the live state (baseline 12 S2) -------------------------------------------------------

    [Fact]
    public async Task Validate_Failure_DoesNotReplaceTheLiveClient()
    {
        var live = new CountingClient { Templates = new List<string> { "from-live", "Default" } };
        var candidate = new CountingClient { Failure = new InvalidOperationException("candidate is wrong") };
        var clients = new Queue<IGCPCASClient>(new IGCPCASClient[] { live, candidate });
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => clients.Dequeue() };
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new Provider(Data()), null!);

        await Assert.ThrowsAsync<InvalidOperationException>(() => gateway.ValidateCAConnectionInfo(Data()));

        Assert.Equal(1, candidate.ValidateCalls);
        Assert.Equal(new[] { "from-live", "Default" }, gateway.GetProductIds());   // still the live client
        await gateway.Ping();
        Assert.Equal(1, live.ValidateCalls);                                        // and Ping still uses it
        Assert.Equal(1, candidate.EnableCalls);                                      // the candidate was enabled once, only to be checked
    }

    [Fact]
    public async Task Validate_Success_AlsoLeavesTheLiveClientAlone_UntilInitializeIsCalledAgain()
    {
        var live = new CountingClient { Templates = new List<string> { "from-live" } };
        var candidate = new CountingClient { Templates = new List<string> { "from-candidate" } };
        var clients = new Queue<IGCPCASClient>(new IGCPCASClient[] { live, candidate });
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => clients.Dequeue() };
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new Provider(Data()), null!);

        await gateway.ValidateCAConnectionInfo(Data());

        Assert.Equal(new[] { "from-live" }, gateway.GetProductIds());
    }

    [Fact]
    public async Task Validate_OfADisabledCandidate_DoesNotDisableTheLiveCa()
    {
        // Old code: the disabled candidate replaced the stored configuration (so Ping skipped) while the old client kept
        // serving the other operations (baseline 12 S2, D3).
        var live = new CountingClient();
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => live };
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new Provider(Data()), null!);

        await gateway.ValidateCAConnectionInfo(Data(enabled: false));
        await gateway.Ping();

        Assert.Equal(1, live.ValidateCalls);   // the live CA is still enabled and still pinged
    }

    // ---- ping --------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Ping_EnabledCa_ChecksTheConnectionOnce_ThroughTheLiveClient()
    {
        var live = new CountingClient();
        int built = 0;
        IAnyCAPlugin gateway = new GCPCASCAPlugin { ClientFactory = _ => { built++; return live; } };
        gateway.Initialize(new Provider(Data()), null!);

        await gateway.Ping();
        await gateway.Ping();

        Assert.Equal(1, built);          // one client per configuration, not one per ping
        Assert.Equal(2, live.ValidateCalls);
    }

    [Theory]
    [InlineData("", "CA Pool test-pool is in Tier Devops, expected Enterprise.")]
    [InlineData("my-ca", "CA my-ca is in tier Devops. Only Enterprise tier is supported.")]
    public async Task Ping_WrongTier_GatewayReceivesAPlainException_WithTheOldMessage(string caId, string message)
    {
        var fake = new FakeCas { Pool = new CaPool { Tier = CaPool.Types.Tier.Devops } };
        fake.Ca.Tier = CaPool.Types.Tier.Devops;
        IAnyCAPlugin gateway = PluginOver(fake, caId);
        gateway.Initialize(new Provider(Data(caId)), null!);

        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => gateway.Ping());

        Assert.Equal(typeof(Exception), ex.GetType());
        Assert.Equal(message, ex.Message);
    }

    [Fact]
    public async Task Ping_CaNotEnabled_GatewayReceivesAPlainException_WithTheOldMessage()
    {
        var fake = new FakeCas();
        fake.Ca.State = CertificateAuthority.Types.State.Staged;
        IAnyCAPlugin gateway = PluginOver(fake, "my-ca");
        gateway.Initialize(new Provider(Data("my-ca")), null!);

        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => gateway.Ping());

        Assert.Equal(typeof(Exception), ex.GetType());
        Assert.Equal("CA my-ca is in state Staged. Expected Enabled.", ex.Message);
    }

    [Fact]
    public async Task Ping_GoogleRpcFailure_ReachesTheGatewayAsTheSameRpcException()
    {
        var failure = new RpcException(new Status(StatusCode.Unavailable, "no route"));
        IAnyCAPlugin gateway = PluginOver(new FakeCas { Failure = failure });
        gateway.Initialize(new Provider(Data()), null!);

        RpcException ex = await Assert.ThrowsAsync<RpcException>(() => gateway.Ping());

        Assert.Same(failure, ex);
    }

    [Fact]
    public async Task Ping_DisabledCa_Completes_AndMakesNoCall()
    {
        var client = new CountingClient();
        IAnyCAPlugin gateway = new GCPCASCAPlugin(client);
        gateway.Initialize(new Provider(new Dictionary<string, object> { ["Enabled"] = false }), null!);

        await gateway.Ping();

        Assert.Equal(0, client.ValidateCalls);
    }

    [Fact]
    public async Task Ping_BeforeInitialize_IsRefusedWithAConfigurationError_Proposed()
    {
        // Before: NullReferenceException (no configuration yet). Now: the base class's refusal.
        IAnyCAPlugin gateway = new GCPCASCAPlugin(new CountingClient());

        CaConfigurationException ex = await Assert.ThrowsAsync<CaConfigurationException>(() => gateway.Ping());

        Assert.Equal("The plugin has not been configured.", ex.Message);
    }

    // ---- Initialize is not moved: it still throws what it threw, and now feeds the base class's settings ----------------

    [Fact]
    public void Initialize_RefusedConfiguration_StillThrowsArgumentException_WithTheSameMessage()
    {
        IAnyCAPlugin gateway = new GCPCASCAPlugin(new CountingClient());

        var ex = Assert.Throws<ArgumentException>(() => gateway.Initialize(new Provider(new Dictionary<string, object>()), null!));

        Assert.Equal("The following required fields are missing or empty: LocationId, ProjectId, CAPool", ex.Message);
    }

    [Fact]
    public async Task OperationsNotMovedYet_StillRunInThePluginsOwnMethods_WhenCalledThroughTheInterface()
    {
        // The class names IAnyCAPlugin again, so the Gateway reaches the plugin's methods and not the base class's.
        var client = new CountingClient { Templates = new List<string> { "t1", "Default" } };
        IAnyCAPlugin gateway = new GCPCASCAPlugin(client);
        // Since M5 run 3 revoke is the base class's, which refuses operations before Initialize (Decided 2026-12-03,
        // runs 1 and 2): configure first. Setup only; no expectation changed.
        gateway.Initialize(new Provider(Data()), null!);

        Assert.Equal(new[] { "t1", "Default" }, gateway.GetProductIds());
        Assert.Equal(50, await gateway.Revoke("id", "00", 5));
        Assert.Equal(new[] { "LocationId", "ProjectId", "CAPool", "CAId", "Enabled", "ServiceAccountKey" }, gateway.GetCAConnectorAnnotations().Keys.ToArray());
        Assert.Equal("Boolean", gateway.GetCAConnectorAnnotations()["Enabled"].Type);
    }

    // ---- the key never reaches a message or a log line -----------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAnErrorMessage_OrALogLine_WhenValidationFails()
    {
        string exceptionText = "";
        List<(Microsoft.Extensions.Logging.LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            var fake = new FakeCas { Pool = new CaPool { Tier = CaPool.Types.Tier.Devops } };
            IAnyCAPlugin plugin = PluginOver(fake);
            try
            {
                await plugin.ValidateCAConnectionInfo(Data(key: FakeKeyJson));
            }
            catch (Exception ex)
            {
                exceptionText = ex.ToString();
            }
        });

        Assert.Contains("expected Enterprise", exceptionText);                   // it did fail, with the old message
        Assert.NotEmpty(logs);                                                    // and the capture worked
        Assert.DoesNotContain(KeyMarker, exceptionText);
        Assert.DoesNotContain(logs, line => line.Text.Contains(KeyMarker));
    }

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAnErrorMessage_OrALogLine_WhenTheConfigurationIsRefused()
    {
        string exceptionText = "";
        var logs = await M4Support.CaptureLogs(async () =>
        {
            IAnyCAPlugin plugin = new GCPCASCAPlugin(new CountingClient());
            try
            {
                await plugin.ValidateCAConnectionInfo(new Dictionary<string, object> { ["ServiceAccountKey"] = FakeKeyJson, ["Enabled"] = "maybe" });
            }
            catch (Exception ex)
            {
                exceptionText = ex.ToString();
            }
        });

        Assert.Contains("Enabled", exceptionText);
        Assert.NotEmpty(logs);
        Assert.DoesNotContain(KeyMarker, exceptionText);
        Assert.DoesNotContain(logs, line => line.Text.Contains(KeyMarker));
    }

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInALogLine_WhenPingSucceedsOrFails()
    {
        var logs = await M4Support.CaptureLogs(async () =>
        {
            var failing = new CountingClient { Failure = new Exception("check failed") };
            IAnyCAPlugin plugin = new GCPCASCAPlugin(failing);
            plugin.Initialize(new Provider(Data(key: FakeKeyJson)), null!);
            await Assert.ThrowsAsync<Exception>(() => plugin.Ping());
            failing.Failure = null;
            await plugin.Ping();
        });

        Assert.NotEmpty(logs);
        Assert.DoesNotContain(logs, line => line.Text.Contains(KeyMarker));
    }

    [Fact]
    public async Task Validate_AndPing_AreLoggedByTheBaseClass_NotByTheMethodEntryExitPairOfTheOldCode()
    {
        // The old Ping/ValidateCAConnectionInfo wrote Trace "Entered/Leaving" lines of their own; the base class now writes
        // a flow (Information begin and end) around each hook. Pinned so the change in log content is visible.
        var logs = await M4Support.CaptureLogs(async () =>
        {
            IAnyCAPlugin plugin = new GCPCASCAPlugin(new CountingClient());
            await plugin.ValidateCAConnectionInfo(Data());
        });

        Assert.Contains(logs, l => l.Level == Microsoft.Extensions.Logging.LogLevel.Information && l.Text.Contains("validate-connection") && l.Text.Contains("begin"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("Entered 'ValidateCAConnectionInfo'"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("Entered 'Ping'"));
    }
}
