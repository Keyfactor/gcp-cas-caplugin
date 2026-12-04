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
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M3: every call the client makes to Google takes a <see cref="CancellationToken"/> and hands it to the SDK
/// through <see cref="CallSettings"/>, and sets nothing else (no retry, no expiration), so the SDK defaults stay in
/// force. The fake overrides the request-level SDK methods, the same approach as <see cref="SyncSkipContinuationTests"/>.
/// The fake's paged enumerables stop with <see cref="OperationCanceledException"/> when the token they were given is
/// cancelled, as the real SDK does when it fetches the next page; that is an assumption about the SDK, not something
/// these tests prove.
/// </summary>
public class ClientAsyncTokenTests
{
    private const string Project = "test-project";
    private const string Location = "europe-west3";
    private const string Pool = "test-pool";

    // ---- token reaches the SDK, and nothing else is set -----------------------------------------------------------

    [Fact]
    public async Task ValidateConnection_PoolLevel_PassesTokenToGetCaPool()
    {
        var fake = new RecordingCasClient { CaPool = new CaPool { Tier = CaPool.Types.Tier.Enterprise } };
        using var cts = new CancellationTokenSource();

        await Client(fake).ValidateConnection(cts.Token);

        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("GetCaPool", call.Method);
        Assert.Equal($"projects/{Project}/locations/{Location}/caPools/{Pool}", ((GetCaPoolRequest)call.Request).Name);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task ValidateConnection_CaLevel_PassesTokenToGetCertificateAuthority()
    {
        var fake = new RecordingCasClient
        {
            CertificateAuthority = new CertificateAuthority
            {
                State = CertificateAuthority.Types.State.Enabled,
                Tier = CaPool.Types.Tier.Enterprise,
                CertificateAuthorityName = new CertificateAuthorityName(Project, Location, Pool, "my-ca"),
            },
        };
        using var cts = new CancellationTokenSource();

        await Client(fake, caId: "my-ca").ValidateConnection(cts.Token);

        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("GetCertificateAuthority", call.Method);
        Assert.Equal($"projects/{Project}/locations/{Location}/caPools/{Pool}/certificateAuthorities/my-ca", ((GetCertificateAuthorityRequest)call.Request).Name);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task DownloadCertificate_PassesTokenToGetCertificate()
    {
        var fake = new RecordingCasClient { Certificate = SomeCertificate("cert-1") };
        using var cts = new CancellationTokenSource();

        AnyCAPluginCertificate result = await Client(fake).DownloadCertificate("cert-1", cts.Token);

        Assert.Equal("cert-1", result.CARequestID);
        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("GetCertificate", call.Method);
        Assert.Equal($"projects/{Project}/locations/{Location}/caPools/{Pool}/certificates/cert-1", ((GetCertificateRequest)call.Request).Name);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task Enroll_PassesTokenToCreateCertificate_AndReportsIssued()
    {
        var fake = new RecordingCasClient { Certificate = SomeCertificate("new-id") };
        using var cts = new CancellationTokenSource();

        EnrollmentResult result = await Client(fake).Enroll(new StubBuilder(SomeRequest("a-csr")), cts.Token);

        Assert.Equal(40, result.Status); // GENERATED, as before
        Assert.Equal("new-id", result.CARequestID);
        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("CreateCertificate", call.Method);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task Enroll_CancelledToken_IsReportedAsCancelled_AsBefore()
    {
        var fake = new RecordingCasClient { Certificate = SomeCertificate("new-id") };
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        EnrollmentResult result = await Client(fake).Enroll(new StubBuilder(SomeRequest("a-csr")), cts.Token);

        Assert.Equal(100, result.Status); // CANCELLED, unchanged mapping (baseline 6.5)
    }

    [Fact]
    public async Task RevokeCertificate_PassesTokenToRevokeCertificate()
    {
        var fake = new RecordingCasClient { Certificate = SomeCertificate("cert-9") };
        using var cts = new CancellationTokenSource();

        await Client(fake).RevokeCertificate("cert-9", RevocationReason.CessationOfOperation, cts.Token);

        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("RevokeCertificate", call.Method);
        var request = (RevokeCertificateRequest)call.Request;
        Assert.Equal($"projects/{Project}/locations/{Location}/caPools/{Pool}/certificates/cert-9", request.Name);
        Assert.Equal(RevocationReason.CessationOfOperation, request.Reason);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    // ---- sync ------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Sync_PassesTokenToListCertificates()
    {
        var fake = new RecordingCasClient();
        fake.CertificatePages.Add(Page());
        using var cts = new CancellationTokenSource();
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await Client(fake).DownloadAllIssuedCertificates(buffer, cts.Token);

        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("ListCertificates", call.Method);
        Assert.Equal($"projects/{Project}/locations/{Location}/caPools/{Pool}", ((ListCertificatesRequest)call.Request).Parent);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task Sync_CancelledToken_Stops_AndStillCompletesTheBuffer()
    {
        var fake = new RecordingCasClient();
        fake.CertificatePages.Add(Page());
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Client(fake).DownloadAllIssuedCertificates(buffer, cts.Token));

        Assert.True(buffer.IsAddingCompleted); // the finally block still ran
        Assert.Empty(buffer);
    }

    // ---- templates -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task GetTemplates_ReadsEveryPage_InOrder_AndAppendsDefaultLast()
    {
        var fake = new RecordingCasClient();
        fake.TemplatePages.Add(TemplatePage("tmpl-a", "tmpl-b"));
        fake.TemplatePages.Add(TemplatePage("tmpl-c"));
        using var cts = new CancellationTokenSource();

        List<string> templates = await Client(fake).GetTemplates(cts.Token);

        Assert.Equal(new[] { "tmpl-a", "tmpl-b", "tmpl-c", "Default" }, templates);
        RecordedCall call = Assert.Single(fake.Calls);
        Assert.Equal("ListCertificateTemplates", call.Method);
        var request = (ListCertificateTemplatesRequest)call.Request;
        Assert.Equal($"projects/{Project}/locations/{Location}", request.Parent);
        Assert.Equal("", request.PageToken);
        Assert.Equal(0, request.PageSize);
        AssertOnlyTokenSet(call.Settings, cts.Token);
    }

    [Fact]
    public async Task GetTemplates_NoTemplatesAtLocation_ReturnsOnlyDefault()
    {
        var fake = new RecordingCasClient();
        fake.TemplatePages.Add(TemplatePage());

        List<string> templates = await Client(fake).GetTemplates(CancellationToken.None);

        Assert.Equal(new[] { "Default" }, templates);
    }

    [Fact]
    public async Task GetTemplates_CancelledToken_Stops()
    {
        var fake = new RecordingCasClient();
        fake.TemplatePages.Add(TemplatePage("tmpl-a"));
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Client(fake).GetTemplates(cts.Token));
    }

    // ---- plugin boundary ---------------------------------------------------------------------------------------------

    [Fact]
    public void Plugin_GetProductIds_ReturnsTheClientsTemplates()
    {
        var plugin = new GCPCASCAPlugin(new StubClient { Templates = new List<string> { "tmpl-a", "Default" } });
        // Since M5 run 7 the base class gives the product list, and refuses operations before Initialize (Decided 2026-12-03): configure first. Setup only.
        plugin.Initialize(new MinimalProvider(), null!);

        Assert.Equal(new[] { "tmpl-a", "Default" }, plugin.GetProductIds());
    }

    [Fact]
    public void Plugin_GetProductIds_FailureSurfacesAsTheRpcException_NotAnAggregate()
    {
        // The plugin still waits for the async call (IAnyCAPlugin 3.0.0 has a synchronous GetProductIds). The failure the
        // blocking SDK call used to throw must still be the RpcException itself.
        var plugin = new GCPCASCAPlugin(new StubClient { TemplatesFailure = new RpcException(new Status(StatusCode.PermissionDenied, "no")) });
        // Setup only, as above (Decided 2026-12-03: initialize first).
        plugin.Initialize(new MinimalProvider(), null!);

        RpcException ex = Assert.Throws<RpcException>(() => plugin.GetProductIds());
        Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
    }

    [Fact]
    public async Task Plugin_Revoke_And_GetSingleRecord_PassNoToken_BecauseTheInterfaceGivesNone()
    {
        var stub = new StubClient();
        var plugin = new GCPCASCAPlugin(stub);
        // Since M5 run 2 the base class refuses operations before Initialize (Decided 2026-12-03), so configure first.
        plugin.Initialize(new MinimalProvider(), null!);

        int status = await plugin.Revoke("cert-9", "00", 5);
        await plugin.GetSingleRecord("cert-9");

        Assert.Equal(50, status);
        Assert.Equal(RevocationReason.CessationOfOperation, stub.RevokedReason);
        Assert.Equal(new[] { CancellationToken.None, CancellationToken.None }, stub.TokensSeen);
    }

    // ---- log content (AGENTS rule 7) ---------------------------------------------------------------------------------

    [Fact]
    public async Task Enroll_TraceLines_DoNotContainTheCsr_OnlyItsFingerprint()
    {
        const string csrText = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBVERYSECRETCSRBODYAAAA\n-----END CERTIFICATE REQUEST-----\n";
        var provider = new CapturingProvider();
        LogHandler.Factory = LoggerFactory.Create(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(provider));
        try
        {
            // Echo the CSR back in the response too, to cover the response line.
            var fake = new RecordingCasClient { Certificate = SomeCertificate("new-id") };
            fake.Certificate.PemCsr = csrText;
            fake.Certificate.Config = new CertificateConfig { PublicKey = new Google.Cloud.Security.PrivateCA.V1.PublicKey { Key = ByteString.CopyFromUtf8(csrText) } };

            await Client(fake).Enroll(new StubBuilder(SomeRequest(csrText)), CancellationToken.None);
        }
        finally
        {
            // LogHandler.Factory has no getter, so the previous factory cannot be put back; leave a provider-less one.
            LogHandler.Factory = LoggerFactory.Create(_ => { });
        }

        string all = string.Join("\n", provider.Lines);
        Assert.Contains("Request Json", all);
        Assert.Contains("Response Json", all);
        Assert.DoesNotContain("MIIBVERYSECRETCSRBODYAAAA", all);
        Assert.DoesNotContain("BEGIN CERTIFICATE REQUEST", all);
        Assert.Contains(Redactor.Csr(csrText), all); // the fingerprint stand-in is there, so two lines can be matched
        Assert.Contains("new-id", all);              // the rest of the request/response is still logged
    }

    [Fact]
    public async Task Enroll_LoggingDoesNotChangeTheRequestSentToGoogle()
    {
        const string csrText = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBAAAA\n-----END CERTIFICATE REQUEST-----\n";
        CreateCertificateRequest request = SomeRequest(csrText);
        byte[] before = request.ToByteArray();
        var fake = new RecordingCasClient { Certificate = SomeCertificate("new-id") };

        await Client(fake).Enroll(new StubBuilder(request), CancellationToken.None);

        Assert.Equal(before, ((CreateCertificateRequest)fake.Calls[0].Request).ToByteArray());
        Assert.Equal(csrText, ((CreateCertificateRequest)fake.Calls[0].Request).Certificate.Config.PublicKey.Key.ToStringUtf8());
    }

    [Fact]
    public void ServiceAccountKey_NeverReachesTheLog_OrTheExceptionText_WhenTheClientIsBuilt()
    {
        // A key that is not valid credential JSON. The client constructor logs at Trace/Debug and then asks Google to build
        // the client; neither the log lines nor whatever Google throws may repeat the key. (Nothing near the key changed in
        // stage M3; this pins the baseline claim that was unverified for the exception text.)
        const string sentinelKey = "{ \"private_key\": \"SENTINEL-KEY-MATERIAL-0123456789\" this is not json";
        var provider = new CapturingProvider();
        LogHandler.Factory = LoggerFactory.Create(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(provider));
        string exceptionText = "";
        try
        {
            try
            {
                _ = new GCPCASClient(Location, Project, Pool, "my-ca", sentinelKey);
            }
            catch (Exception ex)
            {
                exceptionText = ex.ToString();
            }
        }
        finally
        {
            LogHandler.Factory = LoggerFactory.Create(_ => { });
        }

        Assert.DoesNotContain("SENTINEL-KEY-MATERIAL", string.Join(Environment.NewLine, provider.Lines));
        Assert.DoesNotContain("SENTINEL-KEY-MATERIAL", exceptionText);
    }

    // ---- helpers -----------------------------------------------------------------------------------------------------

    private static GCPCASClient Client(RecordingCasClient fake, string caId = "") => new(fake, Project, Location, Pool, caId);

    private static void AssertOnlyTokenSet(CallSettings? settings, CancellationToken expected)
    {
        Assert.NotNull(settings);
        Assert.Equal(expected, settings!.CancellationToken);
        Assert.Null(settings.Retry);      // SDK default retry stays in force
        Assert.Null(settings.Expiration); // SDK default timeout stays in force
    }

    private static Certificate SomeCertificate(string id) => new()
    {
        CertificateName = new CertificateName(Project, Location, Pool, id),
        PemCertificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    };

    private static CreateCertificateRequest SomeRequest(string csrText) => new()
    {
        ParentAsCaPoolName = new CaPoolName(Project, Location, Pool),
        CertificateId = "11111111-2222-3333-4444-555555555555",
        Certificate = new Certificate
        {
            Lifetime = Google.Protobuf.WellKnownTypes.Duration.FromTimeSpan(TimeSpan.FromDays(365)),
            Config = new CertificateConfig
            {
                PublicKey = new Google.Cloud.Security.PrivateCA.V1.PublicKey
                {
                    Format = Google.Cloud.Security.PrivateCA.V1.PublicKey.Types.KeyFormat.Pem,
                    Key = ByteString.CopyFromUtf8(csrText),
                },
            },
        },
    };

    private static ListCertificatesResponse Page() => new();

    private static ListCertificateTemplatesResponse TemplatePage(params string[] ids)
    {
        var response = new ListCertificateTemplatesResponse();
        foreach (string id in ids)
        {
            response.CertificateTemplates.Add(new CertificateTemplate { CertificateTemplateName = new CertificateTemplateName(Project, Location, id) });
        }
        return response;
    }

    private sealed record RecordedCall(string Method, object Request, CallSettings? Settings);

    private sealed class StubBuilder : ICreateCertificateRequestBuilder
    {
        private readonly CreateCertificateRequest _request;
        public StubBuilder(CreateCertificateRequest request) => _request = request;
        public ICreateCertificateRequestBuilder WithCsr(string csr) => this;
        public ICreateCertificateRequestBuilder WithSubject(string subject) => this;
        public ICreateCertificateRequestBuilder WithSans(Dictionary<string, string[]> san) => this;
        public ICreateCertificateRequestBuilder WithEnrollmentProductInfo(EnrollmentProductInfo productInfo) => this;
        public ICreateCertificateRequestBuilder WithRequestFormat(RequestFormat requestFormat) => this;
        public ICreateCertificateRequestBuilder WithEnrollmentType(EnrollmentType enrollmentType) => this;
        public CreateCertificateRequest Build(string locationId, string projectId, string caPool, string caId) => _request;
    }

    /// <summary>Fake gRPC client: records every request-level call with its CallSettings and returns canned answers.</summary>
    private sealed class RecordingCasClient : CertificateAuthorityServiceClient
    {
        public List<RecordedCall> Calls { get; } = new();
        public CaPool CaPool { get; set; } = new();
        public CertificateAuthority CertificateAuthority { get; set; } = new();
        public Certificate Certificate { get; set; } = new();
        public List<ListCertificatesResponse> CertificatePages { get; } = new();
        public List<ListCertificateTemplatesResponse> TemplatePages { get; } = new();

        public override Task<CaPool> GetCaPoolAsync(GetCaPoolRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("GetCaPool", request, callSettings));
            return Task.FromResult(CaPool);
        }

        public override Task<CertificateAuthority> GetCertificateAuthorityAsync(GetCertificateAuthorityRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("GetCertificateAuthority", request, callSettings));
            return Task.FromResult(CertificateAuthority);
        }

        public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("GetCertificate", request, callSettings));
            return Task.FromResult(Certificate);
        }

        public override Task<Certificate> CreateCertificateAsync(CreateCertificateRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("CreateCertificate", request, callSettings));
            callSettings?.CancellationToken?.ThrowIfCancellationRequested(); // what a real gRPC call does with a cancelled token
            return Task.FromResult(Certificate);
        }

        public override Task<Certificate> RevokeCertificateAsync(RevokeCertificateRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("RevokeCertificate", request, callSettings));
            return Task.FromResult(Certificate);
        }

        public override PagedAsyncEnumerable<ListCertificatesResponse, Certificate> ListCertificatesAsync(ListCertificatesRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("ListCertificates", request, callSettings));
            return new FakePaged<ListCertificatesResponse, Certificate>(CertificatePages, r => r.Certificates, callSettings);
        }

        public override PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate> ListCertificateTemplatesAsync(ListCertificateTemplatesRequest request, CallSettings callSettings = null!)
        {
            Calls.Add(new RecordedCall("ListCertificateTemplates", request, callSettings));
            return new FakePaged<ListCertificateTemplatesResponse, CertificateTemplate>(TemplatePages, r => r.CertificateTemplates, callSettings);
        }
    }

    private sealed class FakePaged<TResponse, TItem> : PagedAsyncEnumerable<TResponse, TItem>
    {
        private readonly IReadOnlyList<TResponse> _pages;
        private readonly Func<TResponse, IEnumerable<TItem>> _items;
        private readonly CallSettings? _settings;

        public FakePaged(IReadOnlyList<TResponse> pages, Func<TResponse, IEnumerable<TItem>> items, CallSettings? settings)
        {
            _pages = pages;
            _items = items;
            _settings = settings;
        }

        public override async IAsyncEnumerable<TResponse> AsRawResponses()
        {
            foreach (TResponse page in _pages)
            {
                _settings?.CancellationToken?.ThrowIfCancellationRequested(); // the SDK fetches each page with the call's token
                await Task.Yield();
                yield return page;
            }
        }

        public override async IAsyncEnumerator<TItem> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            foreach (TResponse page in _pages)
            {
                _settings?.CancellationToken?.ThrowIfCancellationRequested();
                await Task.Yield();
                foreach (TItem item in _items(page))
                {
                    yield return item;
                }
            }
        }
    }

    private sealed class StubClient : IGCPCASClient
    {
        public List<string> Templates { get; set; } = new();
        public Exception? TemplatesFailure { get; set; }
        public RevocationReason? RevokedReason { get; private set; }
        public List<CancellationToken> TokensSeen { get; } = new();

        public Task ValidateConnection(CancellationToken cancelToken) => Task.CompletedTask;
        public Task Enable() => Task.CompletedTask;
        public Task Disable() => Task.CompletedTask;
        public bool IsEnabled() => true;

        public Task<List<string>> GetTemplates(CancellationToken cancelToken)
            => TemplatesFailure != null ? Task.FromException<List<string>>(TemplatesFailure) : Task.FromResult(Templates);

        public Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken)
        {
            TokensSeen.Add(cancelToken);
            return Task.FromResult(new AnyCAPluginCertificate { CARequestID = certificateId });
        }

        public Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null)
            => throw new NotSupportedException();

        public Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken)
            => throw new NotSupportedException();

        public Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken)
        {
            RevokedReason = reason;
            TokensSeen.Add(cancelToken);
            return Task.CompletedTask;
        }
    }

    private sealed class MinimalProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new()
        {
            ["LocationId"] = "us-central1", ["ProjectId"] = "p", ["CAPool"] = "pool",
        };
    }

    private sealed class CapturingProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Lines);
        public void Dispose() { }

        private sealed class CapturingLogger : ILogger
        {
            private readonly ConcurrentQueue<string> _lines;
            public CapturingLogger(ConcurrentQueue<string> lines) => _lines = lines;
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => _lines.Enqueue(formatter(state, exception));
        }
    }
}
