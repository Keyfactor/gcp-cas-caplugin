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

using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 3: revoke runs in the toolkit base class's <c>RevokeAsync</c> hook. Every test calls the plugin the way the
/// Gateway does, through <see cref="IAnyCAPlugin"/>, with the real client over a fake gRPC client. What the Gateway receives
/// for each outcome is asserted here; where it differs from before, the baseline (section 14, 2026-12-03) lists the
/// difference as Proposed.
/// </summary>
public class RevokeTests
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-9876543210";
    private const string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>Fake gRPC client: records every revoke request and token, can fail, and counts any read (there must be none).</summary>
    private sealed class FakeRevoke : CertificateAuthorityServiceClient
    {
        public Exception? Failure { get; set; }
        public List<RevokeCertificateRequest> Requests { get; } = new();
        public List<CancellationToken> Tokens { get; } = new();
        public int Reads { get; private set; }

        public override Task<Certificate> RevokeCertificateAsync(RevokeCertificateRequest request, CallSettings callSettings = null!)
        {
            Requests.Add(request);
            Tokens.Add(callSettings?.CancellationToken ?? CancellationToken.None);
            return Failure != null ? Task.FromException<Certificate>(Failure) : Task.FromResult(new Certificate());
        }

        public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
        {
            Reads++;
            return Task.FromResult(new Certificate());
        }
    }

    private static IAnyCAPlugin Plugin(FakeRevoke fake, bool enabled = true, string? key = null)
    {
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => M4Support.Client(fake) };
        var data = new Dictionary<string, object>
        {
            ["LocationId"] = M4Support.Location,
            ["ProjectId"] = M4Support.Project,
            ["CAPool"] = M4Support.Pool,
            ["Enabled"] = enabled,
        };
        if (key != null) data["ServiceAccountKey"] = key;
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new Provider(data), null!);
        return gateway;
    }

    private static string Name(string id) => $"projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}/certificates/{id}";

    // ---- success --------------------------------------------------------------------------------------------------------

    // The expected GCP member is written out for every row (not computed by a cast), so the table is the evidence.
    [Theory]
    [InlineData(0u, RevocationReason.Unspecified)]
    [InlineData(1u, RevocationReason.KeyCompromise)]
    [InlineData(2u, RevocationReason.CertificateAuthorityCompromise)]
    [InlineData(3u, RevocationReason.AffiliationChanged)]
    [InlineData(4u, RevocationReason.Superseded)]
    [InlineData(5u, RevocationReason.CessationOfOperation)]
    [InlineData(6u, RevocationReason.CertificateHold)]
    [InlineData(7u, RevocationReason.PrivilegeWithdrawn)]
    [InlineData(8u, RevocationReason.AttributeAuthorityCompromise)]
    public async Task Success_GatewayReceives50_AndGcpGetsExactlyOneRequestWithTheSameNumberedReason(uint gatewayReason, RevocationReason expected)
    {
        var fake = new FakeRevoke();

        int status = await Plugin(fake).Revoke("abc-1", "0A1B", gatewayReason);

        Assert.Equal(50, status);
        RevokeCertificateRequest request = Assert.Single(fake.Requests);
        Assert.Equal(expected, request.Reason);
        Assert.Equal((int)gatewayReason, (int)request.Reason);
        Assert.Equal(Name("abc-1"), request.Name);
        // Exactly the message the old code built: name and reason, nothing else (no request_id).
        Assert.Equal(new RevokeCertificateRequest { Name = Name("abc-1"), Reason = expected }.ToByteArray(), request.ToByteArray());
    }

    [Fact]
    public async Task Success_ReturnValueIs50_TheGatewaysRevokedStatus()
    {
        Assert.Equal(50, await Plugin(new FakeRevoke()).Revoke("abc-1", "00", 1));
    }

    [Fact]
    public async Task NoReadBeforeOrAfter_GuardRevocationsIsOff()
    {
        var fake = new FakeRevoke();

        await Plugin(fake).Revoke("abc-1", "00", 5);

        Assert.Equal(0, fake.Reads);
        Assert.Single(fake.Requests);
    }

    [Theory]
    [InlineData("00")]
    [InlineData("")]
    [InlineData("not-a-serial")]
    [InlineData(null)]
    public async Task TheSerialNumberIsNotUsed_AsBefore(string? hexSerial)
    {
        var fake = new FakeRevoke();

        int status = await Plugin(fake).Revoke("abc-1", hexSerial!, 5);

        Assert.Equal(50, status);
        Assert.Equal(new RevokeCertificateRequest { Name = Name("abc-1"), Reason = RevocationReason.CessationOfOperation }.ToByteArray(),
            Assert.Single(fake.Requests).ToByteArray());
    }

    [Theory]
    [InlineData("3f2504e0-4f5c-4c0e-9d2e-0a8f6c1b7c11")]
    [InlineData("3F2504E0-4F5C-4C0E-9D2E-0A8F6C1B7C11")]
    [InlineData("baseline-app-01")]
    [InlineData("a_b-C9")]
    [InlineData("x")]
    public async Task TheStoredIdIsSentToGcpUnchanged(string id)
    {
        var fake = new FakeRevoke();

        await Plugin(fake).Revoke(id, "00", 5);

        Assert.Equal(Name(id), Assert.Single(fake.Requests).Name);
    }

    [Fact]
    public async Task RepeatedRevoke_GoesToGcpEachTime_NoIdempotence_AsBefore()
    {
        var fake = new FakeRevoke();
        IAnyCAPlugin plugin = Plugin(fake);

        await plugin.Revoke("abc-1", "00", 5);
        await plugin.Revoke("abc-1", "00", 5);

        Assert.Equal(2, fake.Requests.Count);
        Assert.Equal(0, fake.Reads);
    }

    // ---- reasons the plugin does not send ------------------------------------------------------------------------------

    [Theory]
    [InlineData(9u)]
    [InlineData(10u)]
    [InlineData(11u)]
    [InlineData(100000u)]
    [InlineData(uint.MaxValue)]
    public async Task ReasonAbove8_IsRefusedByTheToolkitBeforeAnyCallToGcp_Proposed(uint gatewayReason)
    {
        // Before: the number was cast to the GCP enum and sent as it was (outcome at GCP UNVERIFIED, probably InvalidArgument).
        // Now: no fallback is configured, so the map refuses it with the toolkit's own message and GCP is never called.
        var fake = new FakeRevoke();

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke("abc-1", "00", gatewayReason));

        Assert.IsType<CaCapabilityException>(failure);
        Assert.StartsWith("This CA cannot record revocation reason ", failure!.Message);
        Assert.Contains("Accepted reasons: Unspecified (0), KeyCompromise (1)", failure.Message);
        Assert.Empty(fake.Requests);
        Assert.Equal(0, fake.Reads);
    }

    [Fact]
    public async Task ReasonAbove8_ThatDoesNotFitAnInt_IsReportedAsMinusOne_Proposed()
    {
        // The Gateway's uint is handed to the hook as an int, so 4294967295 reads as -1 in the toolkit's message.
        Exception? failure = await Record.ExceptionAsync(() => Plugin(new FakeRevoke()).Revoke("abc-1", "00", uint.MaxValue));

        Assert.Contains("revocation reason code -1.", failure!.Message);
    }

    [Fact]
    public async Task TheRefusalMessageNamesGatewayNumber8_AsRemoveFromCrl_ThoughGcpGetsAttributeAuthorityCompromise_Proposed()
    {
        // The toolkit's names are RFC 5280's. The plugin's identity map sends 7 and 8 to GCP's PrivilegeWithdrawn and
        // AttributeAuthorityCompromise (as before), so the list the toolkit prints for the operator is not what GCP records.
        Exception? failure = await Record.ExceptionAsync(() => Plugin(new FakeRevoke()).Revoke("abc-1", "00", 9));

        Assert.Contains("code 7, RemoveFromCrl (8).", failure!.Message);
    }

    // ---- GCP failures ---------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(StatusCode.FailedPrecondition, "certificate already revoked")]
    [InlineData(StatusCode.NotFound, "no such certificate")]
    [InlineData(StatusCode.PermissionDenied, "caller lacks privateca.certificates.revoke")]
    [InlineData(StatusCode.InvalidArgument, "bad reason")]
    [InlineData(StatusCode.Unauthenticated, "no credentials")]
    [InlineData(StatusCode.Unavailable, "try later")]
    public async Task GcpFailure_GatewayReceivesTheSameRpcExceptionObject_AfterOneCall(StatusCode code, string detail)
    {
        var rpc = new RpcException(new Status(code, detail));
        var fake = new FakeRevoke { Failure = rpc };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke("abc-1", "00", 5));

        Assert.Same(rpc, failure);
        Assert.Single(fake.Requests);
    }

    [Fact]
    public async Task RevokingAnAlreadyRevokedCertificate_StillGoesToGcp_AndItsErrorSurfaces()
    {
        // GuardRevocations is off: no read, so the toolkit's "already revoked counts as done" rule does not apply.
        var rpc = new RpcException(new Status(StatusCode.FailedPrecondition, "already revoked"));
        var fake = new FakeRevoke { Failure = rpc };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke("abc-1", "00", 5));

        Assert.Same(rpc, failure);
        Assert.Equal(0, fake.Reads);
    }

    // ---- disabled, not configured, bad id ---------------------------------------------------------------------------------

    [Fact]
    public async Task DisabledCa_GatewayReceivesABusinessException_NoCall_Proposed()
    {
        // Before: NullReferenceException (no client was built for a disabled CA).
        var fake = new FakeRevoke();

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake, enabled: false).Revoke("abc-1", "00", 5));

        Assert.IsType<CaBusinessException>(failure);
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", failure!.Message);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task BeforeInitialize_GatewayReceivesACaConfigurationException_DecidedInRun1And2()
    {
        IAnyCAPlugin plugin = new GCPCASCAPlugin();

        Exception? failure = await Record.ExceptionAsync(() => plugin.Revoke("abc-1", "00", 5));

        Assert.IsType<CaConfigurationException>(failure);
        Assert.Equal("The plugin has not been configured.", failure!.Message);
    }

    [Fact]
    public async Task NullId_IsRefusedByTheGoogleResourceNameClass_NoCall_AsBefore()
    {
        var fake = new FakeRevoke();

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke(null!, "00", 5));

        Assert.IsType<ArgumentNullException>(failure);
        Assert.Equal("certificateId", ((ArgumentNullException)failure!).ParamName);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task EmptyId_IsRefusedByTheGoogleResourceNameClass_NoCall_AsBefore()
    {
        var fake = new FakeRevoke();

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke("", "00", 5));

        Assert.IsType<ArgumentException>(failure);
        Assert.Equal("certificateId", ((ArgumentException)failure!).ParamName);
        Assert.Empty(fake.Requests);
    }

    // ---- cancellation -----------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Cancelled_TheGatewayGivesNoToken_SoTheCallIsNeverCancelledFromTheInterface()
    {
        // IAnyCAPlugin.Revoke has no token (as before: the plugin passed None). What can be shown is that the token the
        // Google call receives cannot be cancelled.
        var fake = new FakeRevoke();

        await Plugin(fake).Revoke("abc-1", "00", 5);

        Assert.False(Assert.Single(fake.Tokens).CanBeCanceled);
    }

    [Fact]
    public async Task Cancelled_IfGoogleReportsCancellation_GatewayReceivesTheSameOperationCanceledException()
    {
        var cancelled = new OperationCanceledException("cancelled by the host");
        var fake = new FakeRevoke { Failure = cancelled };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).Revoke("abc-1", "00", 5));

        Assert.Same(cancelled, failure);
    }

    // ---- the secret -------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAnyMessage_OrAnyLogLine_ForEveryOutcome()
    {
        var messages = new List<string>();
        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            messages.Add((await Plugin(new FakeRevoke(), key: FakeKeyJson).Revoke("s1", "00", 5)).ToString());
            foreach (Exception? failure in new[]
            {
                await Record.ExceptionAsync(() => Plugin(new FakeRevoke(), key: FakeKeyJson).Revoke("s2", "00", 9)),
                await Record.ExceptionAsync(() => Plugin(new FakeRevoke { Failure = new RpcException(new Status(StatusCode.PermissionDenied, "denied")) }, key: FakeKeyJson).Revoke("s3", "00", 5)),
                await Record.ExceptionAsync(() => Plugin(new FakeRevoke(), enabled: false, key: FakeKeyJson).Revoke("s4", "00", 5)),
                await Record.ExceptionAsync(() => Plugin(new FakeRevoke(), key: FakeKeyJson).Revoke("", "00", 5)),
            })
            {
                messages.Add(failure!.ToString());
            }
        });

        Assert.NotEmpty(logs);
        Assert.DoesNotContain(messages, m => m.Contains(KeyMarker));
        Assert.DoesNotContain(logs, l => l.Text.Contains(KeyMarker));
    }

    // ---- what the base class logs and audits -------------------------------------------------------------------------------

    [Fact]
    public async Task TheBaseClassWritesTheFlow_AndAnAuditTrail_ForSuccess()
    {
        var logs = await M4Support.CaptureLogs(async () => await Plugin(new FakeRevoke()).Revoke("aud-1", "0A1B", 5));

        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.Contains("[revoke:") && l.Text.Contains("begin"));
        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.Contains("[revoke:") && l.Text.Contains("end ("));
        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text == "AUDIT revoke target=aud-1 outcome=Attempted serial=0A1B reason=5");
        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text == "AUDIT revoke target=aud-1 outcome=Succeeded serial=0A1B reason=5");
        // The plugin's own old Debug line (with its garbled wording, D19) is gone; the client's Debug line stays.
        Assert.DoesNotContain(logs, l => l.Text.Contains("withKeyfactor.PKI.Enums.EJBCA.EndEntityStatus"));
        Assert.Contains(logs, l => l.Level == LogLevel.Debug && l.Text.Contains("Revoking certificate with ID aud-1 for reason CessationOfOperation"));
    }

    [Fact]
    public async Task TheAuditTrail_RecordsARefusedReason_AWarningForAGcpFailure_AndNothingForADisabledCa()
    {
        var logs = await M4Support.CaptureLogs(async () =>
        {
            await Record.ExceptionAsync(() => Plugin(new FakeRevoke(), key: FakeKeyJson).Revoke("aud-2", "00", 9));
            await Record.ExceptionAsync(() => Plugin(new FakeRevoke { Failure = new RpcException(new Status(StatusCode.FailedPrecondition, "already revoked")) }).Revoke("aud-3", "00", 5));
            await Record.ExceptionAsync(() => Plugin(new FakeRevoke(), enabled: false).Revoke("aud-4", "00", 5));
        });

        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.StartsWith("AUDIT revoke target=aud-2 outcome=Refused This CA cannot record revocation reason"));
        Assert.Contains(logs, l => l.Level == LogLevel.Warning && l.Text.StartsWith("AUDIT revoke target=aud-3 outcome=Failed") && l.Text.Contains("already revoked"));
        Assert.Contains(logs, l => l.Level == LogLevel.Error && l.Text.Contains("failed in step 'revoke'") && l.Text.Contains("already revoked"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("AUDIT") && l.Text.Contains("aud-4"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("AUDIT") && l.Text.Contains(KeyMarker));
    }

    [Fact]
    public async Task TheAuditTrail_LeavesACancelledRevocationAtAttempted_NoOutcomeLine()
    {
        // Found by running: a cancellation passes through as a warning and the audit trail has no second line for it.
        var logs = await M4Support.CaptureLogs(async () =>
            await Record.ExceptionAsync(() => Plugin(new FakeRevoke { Failure = new OperationCanceledException() }).Revoke("aud-5", "00", 5)));

        Assert.Contains(logs, l => l.Text == "AUDIT revoke target=aud-5 outcome=Attempted serial=00 reason=5");
        Assert.DoesNotContain(logs, l => l.Text.StartsWith("AUDIT revoke target=aud-5 outcome=Succeeded")
            || l.Text.StartsWith("AUDIT revoke target=aud-5 outcome=Failed")
            || l.Text.StartsWith("AUDIT revoke target=aud-5 outcome=Refused"));
    }
}
