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
using System.Security.Cryptography.X509Certificates;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 4: synchronization runs in the toolkit base class's <c>ListCertificatesAsync</c> hook. Every test calls the
/// plugin the way the Gateway does, through <see cref="IAnyCAPlugin"/>, with the real client over a fake gRPC client, and
/// looks at what reaches the Gateway's buffer. Where the outcome differs from before the move, the baseline (sections 6.10 and
/// 14, 2026-12-03) lists the difference as Proposed; the old outcome was compared record by record in a scratch harness
/// (baseline, "M5 run 4 changes").
/// </summary>
public class SynchronizeTests : IDisposable
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-9876543210";
    private const string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";
    private static readonly DateTime T0 = new(2026, 2, 3, 4, 5, 6, 789, DateTimeKind.Utc);

    private readonly X509Certificate2 _root = M4Support.Pki.Make("Test Root CA", null, true, days: 90);
    private readonly X509Certificate2 _intermediate;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2 _selfSigned = M4Support.Pki.Make("self.example.test");
    private readonly X509Certificate2 _otherSelfSigned = M4Support.Pki.Make("other.example.test");
    private readonly X509Certificate2 _trailingBackslash = M4Support.Pki.Make(@"shape1.lab.test\");
    private readonly string _pem;

    public SynchronizeTests()
    {
        _intermediate = M4Support.Pki.Make("Test Issuing CA", _root, true, days: 60);
        _leaf = M4Support.Pki.Make("leaf.example.test", _intermediate);
        _pem = M4Support.Pki.Pem(_leaf);
    }

    public void Dispose()
    {
        _root.Dispose();
        _intermediate.Dispose();
        _leaf.Dispose();
        _selfSigned.Dispose();
        _otherSelfSigned.Dispose();
        _trailingBackslash.Dispose();
    }

    // ---- fakes and helpers ---------------------------------------------------------------------------------------------

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>A reader that says the Gateway already holds every record as issued.</summary>
    private sealed class HoldsEverything : ICertificateDataReader
    {
        public List<string> Asked { get; } = new();
        public Task<bool> DoesCertExistForRequestID(string requestId) { Asked.Add(requestId); return Task.FromResult(true); }
        public DateTime? GetExpirationDateByRequestId(string requestId) { Asked.Add(requestId); return null; }
        public Task<string> GetRequestIDBySerialNumber(string serialNumber) => Task.FromResult<string>(null!);
        public Task<int> GetStatusByRequestID(string requestId) { Asked.Add(requestId); return Task.FromResult(40); }
    }

    /// <summary>Fake gRPC client for the list call: canned pages, failures at chosen places, every request and token recorded.</summary>
    private sealed class ListFake : CertificateAuthorityServiceClient
    {
        public List<ListCertificatesResponse> Pages { get; } = new();
        public List<ListCertificatesRequest> Requests { get; } = new();
        public List<CancellationToken> Tokens { get; } = new();
        public List<CallSettings?> Settings { get; } = new();
        public Exception? FailOnCall { get; set; }
        public Dictionary<int, Exception> FailBeforePage { get; } = new();
        public Exception? FailAfterLastPage { get; set; }
        public Action<int>? OnPage { get; set; }

        public override PagedAsyncEnumerable<ListCertificatesResponse, Certificate> ListCertificatesAsync(ListCertificatesRequest request, CallSettings callSettings = null!)
        {
            Requests.Add(request);
            Settings.Add(callSettings);
            CancellationToken token = callSettings?.CancellationToken ?? CancellationToken.None;
            Tokens.Add(token);
            if (FailOnCall != null)
            {
                throw FailOnCall;
            }
            return new Paged(this, token);
        }

        private sealed class Paged : PagedAsyncEnumerable<ListCertificatesResponse, Certificate>
        {
            private readonly ListFake _fake;
            private readonly CancellationToken _token;
            public Paged(ListFake fake, CancellationToken token) { _fake = fake; _token = token; }

            public override async IAsyncEnumerable<ListCertificatesResponse> AsRawResponses()
            {
                for (int i = 0; i < _fake.Pages.Count; i++)
                {
                    _token.ThrowIfCancellationRequested();
                    if (_fake.FailBeforePage.TryGetValue(i, out Exception? failure))
                    {
                        throw failure;
                    }
                    _fake.OnPage?.Invoke(i);
                    await Task.Yield();
                    yield return _fake.Pages[i];
                }
                if (_fake.FailAfterLastPage != null)
                {
                    throw _fake.FailAfterLastPage;
                }
            }

            public override async IAsyncEnumerator<Certificate> GetAsyncEnumerator(CancellationToken cancellationToken = default)
            {
                await Task.Yield();
                yield break;
            }
        }
    }

    private static ListCertificatesResponse Page(params Certificate[] certificates)
    {
        var page = new ListCertificatesResponse();
        page.Certificates.AddRange(certificates);
        return page;
    }

    private static Certificate Issued(string id, string pem, string? template = null, string? issuerCa = null, Certificate.Types.RevocationDetails? revoked = null)
    {
        var certificate = new Certificate { CertificateName = M4Support.Name(id), PemCertificate = pem };
        if (template != null)
        {
            certificate.CertificateTemplate = new CertificateTemplateName(M4Support.Project, M4Support.Location, template).ToString();
        }
        if (issuerCa != null)
        {
            certificate.IssuerCertificateAuthority = new CertificateAuthorityName(M4Support.Project, M4Support.Location, M4Support.Pool, issuerCa).ToString();
        }
        if (revoked != null)
        {
            certificate.RevocationDetails = revoked;
        }
        return certificate;
    }

    private static (GCPCASCAPlugin Plugin, GCPCASClient Client) Make(ListFake fake, bool enabled = true, string caId = "", string? key = null, bool initialize = true, ICertificateDataReader? reader = null)
    {
        var client = new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, caId);
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => client };
        if (initialize)
        {
            var data = new Dictionary<string, object>
            {
                ["LocationId"] = M4Support.Location,
                ["ProjectId"] = M4Support.Project,
                ["CAPool"] = M4Support.Pool,
                ["Enabled"] = enabled,
            };
            if (caId != "") data["CAId"] = caId;
            if (key != null) data["ServiceAccountKey"] = key;
            ((IAnyCAPlugin)plugin).Initialize(new Provider(data), reader!);
        }
        return (plugin, client);
    }

    private sealed record Outcome(BlockingCollection<AnyCAPluginCertificate> Buffer, Exception? Error, List<(LogLevel Level, string Text)> Logs)
    {
        public List<string> Ids => Buffer.Select(c => c.CARequestID).ToList();
    }

    /// <summary>Runs one synchronization through <see cref="IAnyCAPlugin"/>; the plugin is built inside so its log lines are captured.</summary>
    private static Task<Outcome> Run(Func<IAnyCAPlugin> make, DateTime? last = null, bool full = false, CancellationToken token = default)
        => Run(() => Task.FromResult(make()), last, full, token);

    private static async Task<Outcome> Run(Func<Task<IAnyCAPlugin>> make, DateTime? last = null, bool full = false, CancellationToken token = default)
    {
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        Exception? error = null;
        var logs = await M4Support.CaptureLogs(async () =>
        {
            IAnyCAPlugin gateway = await make();
            try
            {
                await gateway.Synchronize(buffer, last, full, token);
            }
            catch (Exception e)
            {
                error = e;
            }
        });
        return new Outcome(buffer, error, logs);
    }

    private static Task<Outcome> Run(ListFake fake, DateTime? last = null, bool full = false, CancellationToken token = default, string caId = "", string? key = null)
        => Run(() => Make(fake, caId: caId, key: key).Plugin, last, full, token);

    private ListFake FakeWith(params Certificate[] certificates)
    {
        var fake = new ListFake();
        fake.Pages.Add(Page(certificates));
        return fake;
    }

    // ---- the request to GCP: filter in each mode ------------------------------------------------------------------------

    [Fact]
    public async Task FirstFullSync_NoLastSync_AsksForEverything_NoFilter()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(fake, last: null, full: true);

        Assert.Null(result.Error);
        ListCertificatesRequest request = Assert.Single(fake.Requests);
        Assert.Equal($"projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}", request.Parent);
        Assert.Equal("", request.Filter);
        Assert.Equal(0, request.PageSize);
        Assert.Equal("", request.PageToken);
        Assert.Equal("", request.OrderBy);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(new[] { "a-1" }, result.Ids);
    }

    [Fact]
    public async Task IncrementalSync_NoLastSync_AsksForEverything_NoFilter()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(fake, last: null, full: false);

        Assert.Null(result.Error);
        Assert.Equal("", Assert.Single(fake.Requests).Filter);
    }

    [Fact]
    public async Task IncrementalSync_WithLastSync_FiltersOnUpdateTime_TheExactString()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(fake, last: new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), full: false);

        Assert.Null(result.Error);
        Assert.Equal("update_time >= \"2026-01-02T03:04:05Z\"", Assert.Single(fake.Requests).Filter);
    }

    [Fact]
    public async Task IncrementalSync_KeepsTheFractionOfASecond()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        await Run(fake, last: new DateTime(2026, 1, 2, 3, 4, 5, 678, DateTimeKind.Utc), full: false);

        Assert.Equal("update_time >= \"2026-01-02T03:04:05.678Z\"", Assert.Single(fake.Requests).Filter);
    }

    [Fact]
    public async Task FullSync_EvenWithALastSync_ClearsTheFilter()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(fake, last: new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), full: true);

        Assert.Null(result.Error);
        Assert.Equal("", Assert.Single(fake.Requests).Filter);
    }

    [Theory]
    [InlineData(DateTimeKind.Utc)]
    [InlineData(DateTimeKind.Local)]
    [InlineData(DateTimeKind.Unspecified)]
    public async Task IncrementalSync_TheTimeIsConvertedToUtc_AsTheOldCodeDid_ForEveryKind(DateTimeKind kind)
    {
        // Old: Timestamp.FromDateTime(issuedAfter.ToUniversalTime()). An Unspecified time is read as local time, as before
        // (the toolkit alone would have read it as UTC; the plugin converts first, see the baseline).
        var last = new DateTime(2026, 7, 2, 3, 4, 5, kind);
        var fake = FakeWith(Issued("a-1", _pem));

        await Run(fake, last: last, full: false);

        string expected = $"update_time >= {Timestamp.FromDateTime(last.ToUniversalTime())}";
        Assert.Equal(expected, Assert.Single(fake.Requests).Filter);
    }

    [Theory]
    [InlineData(DateTimeKind.Unspecified)]
    [InlineData(DateTimeKind.Utc)]
    public async Task IncrementalSync_MinValue_IsConvertedLikeBefore(DateTimeKind kind)
    {
        var last = DateTime.SpecifyKind(DateTime.MinValue, kind);
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(fake, last: last, full: false);

        Assert.Null(result.Error);
        Assert.Equal($"update_time >= {Timestamp.FromDateTime(last.ToUniversalTime())}", Assert.Single(fake.Requests).Filter);
    }

    [Fact]
    public async Task TheListCall_CarriesOnlyACancellableToken_NoRetryNoExpiration()
    {
        // The token is no longer the Gateway's own object: the toolkit hands the hook one linked to it (the cancellation
        // tests below show it follows the Gateway's token). Retry and timeout stay the SDK's defaults, as before.
        var fake = FakeWith(Issued("a-1", _pem));
        using var cts = new CancellationTokenSource();

        await Run(fake, token: cts.Token);

        Assert.True(Assert.Single(fake.Tokens).CanBeCanceled);
        CallSettings settings = Assert.Single(fake.Settings)!;
        Assert.Null(settings.Expiration);
        Assert.Null(settings.Retry);
    }

    [Fact]
    public async Task RemovedSettings_SyncFilterDays_ForceCompleteSync_DoNotChangeTheFilter()
    {
        // The toolkit combines SyncFilterDays with the last run time. The plugin removed that setting (the operator cannot
        // set it), and a value saved under that name is ignored, so the filter is the last sync time exactly, as before.
        var fake = FakeWith(Issued("a-1", _pem));
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        var client = new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, "");
        IAnyCAPlugin gateway = new GCPCASCAPlugin { ClientFactory = _ => client };
        gateway.Initialize(new Provider(new Dictionary<string, object>
        {
            ["LocationId"] = M4Support.Location,
            ["ProjectId"] = M4Support.Project,
            ["CAPool"] = M4Support.Pool,
            ["SyncFilterDays"] = 7,
            ["ForceCompleteSync"] = true,
        }), null!);

        await gateway.Synchronize(buffer, new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), false, CancellationToken.None);

        Assert.Equal("update_time >= \"2026-01-02T03:04:05Z\"", Assert.Single(fake.Requests).Filter);
        Assert.Equal(new[] { "a-1" }, buffer.Select(c => c.CARequestID).ToList());
    }

    // ---- what a record carries to the Gateway ---------------------------------------------------------------------------

    [Fact]
    public async Task Record_Issued_BareId_Status40_ProductDefault_PemTextExactlyAsSent_NoRevocation()
    {
        var fake = FakeWith(Issued("abc-1", _pem));

        Outcome result = await Run(fake);

        AnyCAPluginCertificate record = Assert.Single(result.Buffer);
        Assert.Equal("abc-1", record.CARequestID);
        Assert.Equal(40, record.Status);
        Assert.Equal("Default", record.ProductID);
        Assert.Equal(_pem, record.Certificate);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", record.Certificate);
        Assert.Null(record.RevocationDate);
        Assert.Null(record.RevocationReason);
    }

    [Fact]
    public async Task Record_WithATemplate_ProductIsTheTemplateId()
    {
        var fake = FakeWith(Issued("t-1", _pem, template: "my-template"));

        Outcome result = await Run(fake);

        Assert.Equal("my-template", Assert.Single(result.Buffer).ProductID);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    public async Task Record_Revoked_Status50_TheUtcDate_AndGcpsRawReasonNumber(int gcpReason)
    {
        DateTime when = T0.AddDays(gcpReason);
        var fake = FakeWith(Issued("r-1", _pem, template: "other-template", revoked: new Certificate.Types.RevocationDetails
        {
            RevocationState = (RevocationReason)gcpReason,
            RevocationTime = Timestamp.FromDateTime(when),
        }));

        Outcome result = await Run(fake);

        AnyCAPluginCertificate record = Assert.Single(result.Buffer);
        Assert.Equal(50, record.Status);
        Assert.Equal(when, record.RevocationDate);
        Assert.Equal(DateTimeKind.Utc, record.RevocationDate!.Value.Kind);
        Assert.Equal(gcpReason, record.RevocationReason);
        Assert.Equal("other-template", record.ProductID);
        Assert.Equal(_pem, record.Certificate);
    }

    [Theory]
    [InlineData("5ed475c7-8c26-4b0a-be6d-b7b9f061dfb0")]
    [InlineData("272C1628-2B71-4034-AFB7-669BCDE31C77")]
    [InlineData("baseline-app-01")]
    [InlineData("shape1")]
    [InlineData("a_b-C9")]
    [InlineData("x")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task Record_TheIdIsReportedUnchanged(string id)
    {
        var fake = FakeWith(Issued(id, _pem));

        Outcome result = await Run(fake);

        Assert.Equal(id, Assert.Single(result.Buffer).CARequestID);
    }

    [Fact]
    public async Task Record_AnExpiredCertificate_IsStillHandedOver()
    {
        // The toolkit can skip expired certificates (its IgnoreExpired setting); the plugin never offered it, it is off,
        // and the record does not carry an expiry, so nothing is skipped, as before.
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        using X509Certificate2 expired = new CertificateRequest("CN=expired.example.test", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-5));
        string pem = M4Support.Pki.Pem(expired);
        var fake = FakeWith(Issued("old-1", pem));

        Outcome result = await Run(fake);

        AnyCAPluginCertificate record = Assert.Single(result.Buffer);
        Assert.Equal("old-1", record.CARequestID);
        Assert.Equal(pem, record.Certificate);
    }

    [Fact]
    public async Task Record_TheOnlyDifferenceFromTheToolkitsOwnMapping_IsTheCertificateText()
    {
        // The base class's own Synchronize hands the Gateway base64 DER without headers (found by running; the XML says only
        // that the Gateway stores that form). The plugin's Synchronize keeps the PEM (Q22). Every other field must be equal.
        var fake = new ListFake();
        fake.Pages.Add(Page(
            Issued("m-1", _pem),
            Issued("m-2", M4Support.Pki.Pem(_selfSigned), template: "tmpl", revoked: new Certificate.Types.RevocationDetails
            {
                RevocationState = RevocationReason.KeyCompromise,
                RevocationTime = Timestamp.FromDateTime(T0),
            })));
        var (plugin, _) = Make(fake);
        var mine = new BlockingCollection<AnyCAPluginCertificate>();
        var toolkits = new BlockingCollection<AnyCAPluginCertificate>();

        await ((IAnyCAPlugin)plugin).Synchronize(mine, null, false, CancellationToken.None);
        await ((CAPluginBase<GCPCASConfig>)plugin).Synchronize(toolkits, null, false, CancellationToken.None);

        List<AnyCAPluginCertificate> a = mine.ToList();
        List<AnyCAPluginCertificate> b = toolkits.ToList();
        Assert.Equal(a.Count, b.Count);
        var properties = typeof(AnyCAPluginCertificate).GetProperties().Where(p => p.Name != nameof(AnyCAPluginCertificate.Certificate)).ToList();
        Assert.NotEmpty(properties);
        for (int i = 0; i < a.Count; i++)
        {
            foreach (var property in properties)
            {
                Assert.Equal(property.GetValue(b[i]), property.GetValue(a[i]));
            }
            Assert.StartsWith("-----BEGIN CERTIFICATE-----", a[i].Certificate);
            Assert.DoesNotContain("-----BEGIN", b[i].Certificate); // what the toolkit would have sent
        }
        Assert.Equal(Convert.ToBase64String(_leaf.RawData), b[0].Certificate.Replace("\r", "").Replace("\n", ""));
    }

    // ---- certificate texts: the subject guard decides, the Gateway gets the text as sent --------------------------------

    private string Text(string name)
    {
        string Pem(X509Certificate2 c) => M4Support.Pki.Pem(c);
        const string FakeBlock = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        return name switch
        {
            "leaf pem" => Pem(_leaf),
            "leaf pem without final newline" => Pem(_leaf).TrimEnd(),
            "leaf pem with CRLF" => Pem(_leaf).Replace("\n", "\r\n"),
            "text before the pem" => "Subject: x\nIssuer: y\n" + Pem(_leaf),
            "other block before the certificate" => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + Pem(_selfSigned),
            "chain leaf, issuer, root" => Pem(_leaf) + Pem(_intermediate) + Pem(_root),
            "chain root, issuer, leaf" => Pem(_root) + Pem(_intermediate) + Pem(_leaf),
            "chain issuer, leaf" => Pem(_intermediate) + Pem(_leaf),
            "same certificate twice" => Pem(_leaf) + Pem(_leaf),
            "two unrelated certificates" => Pem(_selfSigned) + Pem(_otherSelfSigned),
            "empty" => "",
            "blanks" => "  \n\t ",
            "garbage text" => "this is not a certificate",
            "der base64, one line" => Convert.ToBase64String(_selfSigned.RawData),
            "der base64, wrapped" => Convert.ToBase64String(_selfSigned.RawData, Base64FormattingOptions.InsertLineBreaks),
            "pem with unreadable body" => FakeBlock,
            "leaf then unreadable block" => Pem(_leaf) + FakeBlock,
            "unreadable block then leaf" => FakeBlock + Pem(_leaf),
            "wrong pem label" => Pem(_selfSigned).Replace("CERTIFICATE", "X509 CERTIFICATE"),
            "subject ends in a backslash" => Pem(_trailingBackslash),
            _ => throw new ArgumentOutOfRangeException(nameof(name), name, null),
        };
    }

    // name, whether the Gateway gets it (the same decisions as CertificateParsingTests, which pins the client)
    public static IEnumerable<object[]> TextCases => new[]
    {
        new object[] { "leaf pem", true },
        new object[] { "leaf pem without final newline", true },
        new object[] { "leaf pem with CRLF", true },
        new object[] { "text before the pem", true },
        new object[] { "other block before the certificate", true },
        new object[] { "chain leaf, issuer, root", false },
        new object[] { "chain root, issuer, leaf", false },
        new object[] { "chain issuer, leaf", false },
        new object[] { "same certificate twice", false },
        new object[] { "two unrelated certificates", false },
        new object[] { "empty", false },
        new object[] { "blanks", false },
        new object[] { "garbage text", false },
        new object[] { "der base64, one line", false },
        new object[] { "der base64, wrapped", false },
        new object[] { "pem with unreadable body", false },
        new object[] { "leaf then unreadable block", false },
        new object[] { "unreadable block then leaf", false },
        new object[] { "wrong pem label", false },
        new object[] { "subject ends in a backslash", false },
    };

    [Theory]
    [MemberData(nameof(TextCases))]
    public async Task CertificateText_TheGuardDecides_AndTheGatewayGetsTheTextExactlyAsSent(string name, bool handedOver)
    {
        string text = Text(name);
        var fake = FakeWith(Issued("id-1", text));

        Outcome result = await Run(fake);

        Assert.Null(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        if (handedOver)
        {
            AnyCAPluginCertificate record = Assert.Single(result.Buffer);
            Assert.Equal(text, record.Certificate);
            Assert.DoesNotContain(result.Logs, l => l.Level == LogLevel.Error);
        }
        else
        {
            Assert.Empty(result.Buffer);
            Assert.Contains(result.Logs, l => l.Level == LogLevel.Error && l.Text.Contains("[SYNC-SKIP] Skipping certificate id-1 - its subject would fail the AnyCA Gateway X509Name parse and abort the sync. Subject='"));
        }
    }

    [Fact]
    public async Task BadSubject_IsSkipped_SyncContinues_AcrossPages_TheErrorAndSummaryLinesAreUnchanged()
    {
        // The ticket fixture of SyncSkipContinuationTests, through the plugin: only shape1 (a CN ending in one backslash) is skipped.
        var fake = new ListFake();
        fake.Pages.Add(Page(
            Issued("good-1", M4Support.Pki.Pem(M4Support.Pki.Make("app-01.lab.test"))),
            Issued("shape1", M4Support.Pki.Pem(_trailingBackslash)),
            Issued("good-2", M4Support.Pki.Pem(M4Support.Pki.Make("app-02.lab.test")))));
        fake.Pages.Add(Page(
            Issued("good-3", M4Support.Pki.Pem(M4Support.Pki.Make("mq-01.lab.test"))),
            Issued("good-4", M4Support.Pki.Pem(M4Support.Pki.Make("web-01.lab.test")))));

        Outcome result = await Run(fake);

        Assert.Null(result.Error);
        Assert.Equal(new[] { "good-1", "good-2", "good-3", "good-4" }, result.Ids);
        Assert.True(result.Buffer.IsAddingCompleted);
        var skip = Assert.Single(result.Logs, l => l.Text.StartsWith("[SYNC-SKIP]"));
        Assert.Equal(LogLevel.Error, skip.Level);
        Assert.Equal(@"[SYNC-SKIP] Skipping certificate shape1 - its subject would fail the AnyCA Gateway X509Name parse and abort the sync. Subject='CN=shape1.lab.test\', reason: badly formatted directory string", skip.Text);
        var diag = Assert.Single(result.Logs, l => l.Text.Contains("[SYNC-DIAG] Handed"));
        Assert.Equal(LogLevel.Information, diag.Level);
        Assert.Equal("[SYNC-DIAG] Handed 4 certificate(s) to the AnyCA Gateway buffer; skipped 1 certificate(s) with subjects the gateway cannot parse. Review the per-record [SYNC-DIAG]/[SYNC-SKIP] lines above for details.", diag.Text);
    }

    // ---- the outcomes of section 6.10 -------------------------------------------------------------------------------------

    [Fact]
    public async Task Empty_NoCertificates_ReturnsNormally_BufferCompleted_Empty()
    {
        Outcome onePageEmpty = await Run(FakeWith());
        Outcome noPages = await Run(new ListFake());

        foreach (Outcome result in new[] { onePageEmpty, noPages })
        {
            Assert.Null(result.Error);
            Assert.True(result.Buffer.IsAddingCompleted);
            Assert.Empty(result.Buffer);
            Assert.Contains(result.Logs, l => l.Text.Contains("[SYNC-DIAG] Handed 0 certificate(s)"));
        }
    }

    [Fact]
    public async Task ManyPages_AllRecordsInGcpsOrder_AnEmptyPageBetweenIsFine()
    {
        var fake = new ListFake();
        for (int page = 0; page < 5; page++)
        {
            fake.Pages.Add(Page(Enumerable.Range(0, 7).Select(i => Issued($"p{page}-c{i}", _pem)).ToArray()));
        }
        fake.Pages.Insert(3, Page());

        Outcome result = await Run(fake);

        Assert.Null(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        string[] expected = Enumerable.Range(0, 5).SelectMany(p => Enumerable.Range(0, 7).Select(i => $"p{p}-c{i}")).ToArray();
        Assert.Equal(expected, result.Ids);
        Assert.Single(fake.Requests); // paging is the SDK's: one list call
    }

    [Fact]
    public async Task CaIdFilter_OnlyCertificatesOfThatCa_InOrder_AcrossPages()
    {
        var fake = new ListFake();
        fake.Pages.Add(Page(Issued("mine-1", _pem, issuerCa: "my-ca"), Issued("theirs-1", _pem, issuerCa: "other-ca")));
        fake.Pages.Add(Page(Issued("mine-2", _pem, issuerCa: "my-ca"), Issued("theirs-2", _pem, issuerCa: "other-ca")));

        Outcome result = await Run(fake, caId: "my-ca");

        Assert.Null(result.Error);
        Assert.Equal(new[] { "mine-1", "mine-2" }, result.Ids);
        Assert.Equal("", Assert.Single(fake.Requests).Filter); // the CA filter is client side: the request does not carry it
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Trace && l.Text.Contains("Skipping certificate theirs-1 - issued by other-ca, not my-ca"));
    }

    [Fact]
    public async Task CaIdFilter_WrongCaId_ZeroCertificates_NoError()
    {
        var fake = FakeWith(Issued("a-1", _pem, issuerCa: "my-ca"));

        Outcome result = await Run(fake, caId: "nope");

        Assert.Null(result.Error);
        Assert.Empty(result.Buffer);
        Assert.True(result.Buffer.IsAddingCompleted);
    }

    [Fact]
    public async Task CaIdEmpty_NoClientSideFilter_EvenWhenTheIssuerIsMissing()
    {
        var fake = FakeWith(Issued("a-1", _pem, issuerCa: "my-ca"), Issued("a-2", _pem), Issued("a-3", _pem, issuerCa: "other-ca"));

        Outcome result = await Run(fake, caId: "");

        Assert.Null(result.Error);
        Assert.Equal(new[] { "a-1", "a-2", "a-3" }, result.Ids);
    }

    [Fact]
    public async Task CaIdFilter_AMalformedIssuer_AbortsTheWholeSync_AsBefore_BufferCompleted_EarlierRecordsDelivered()
    {
        var fake = FakeWith(Issued("mine-1", _pem, issuerCa: "my-ca"), Issued("no-issuer", _pem), Issued("after", _pem, issuerCa: "my-ca"));

        Outcome result = await Run(fake, caId: "my-ca");

        Assert.IsAssignableFrom<ArgumentException>(result.Error);
        Assert.Equal("The given resource-name matches no pattern.", result.Error!.Message);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(new[] { "mine-1" }, result.Ids);
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Error && l.Text == "Unexpected error while fetching certificates: The given resource-name matches no pattern.");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task ResourceExhausted_TheSameRpcException_BufferCompleted_EarlierRecordsDelivered_RateLimitLineKept(int failBeforePage)
    {
        var failure = new RpcException(new Status(StatusCode.ResourceExhausted, "quota"));
        var fake = new ListFake();
        fake.Pages.Add(Page(Issued("a-1", _pem), Issued("a-2", _pem)));
        fake.Pages.Add(Page(Issued("b-1", _pem)));
        fake.FailBeforePage[failBeforePage] = failure;

        Outcome result = await Run(fake);

        Assert.Same(failure, result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(failBeforePage == 0 ? Array.Empty<string>() : new[] { "a-1", "a-2" }, result.Ids);
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Error && l.Text.StartsWith("Rate limit exceeded while fetching certificates:"));
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Error && l.Text.Contains("failed in step"));
    }

    [Theory]
    [InlineData(StatusCode.PermissionDenied)]
    [InlineData(StatusCode.Unavailable)]
    [InlineData(StatusCode.NotFound)]
    [InlineData(StatusCode.Unauthenticated)]
    public async Task OtherRpcException_TheSameObject_BufferCompleted(StatusCode code)
    {
        var failure = new RpcException(new Status(code, "detail"));
        var fake = new ListFake();
        fake.Pages.Add(Page(Issued("a-1", _pem)));
        fake.Pages.Add(Page(Issued("b-1", _pem)));
        fake.FailBeforePage[1] = failure;

        Outcome result = await Run(fake);

        Assert.Same(failure, result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(new[] { "a-1" }, result.Ids);
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Error && l.Text.StartsWith("Unexpected error while fetching certificates:"));
    }

    [Fact]
    public async Task AnyOtherException_AfterTheLastPage_TheSameObject_AllRecordsDelivered_BufferCompleted()
    {
        var failure = new InvalidOperationException("boom");
        var fake = FakeWith(Issued("a-1", _pem), Issued("a-2", _pem));
        fake.FailAfterLastPage = failure;

        Outcome result = await Run(fake);

        Assert.Same(failure, result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(new[] { "a-1", "a-2" }, result.Ids);
    }

    [Fact]
    public async Task FailureBeforeTheDownloadStarts_TheListCallItselfThrows_BufferIsStillCompleted()
    {
        // The old plugin left the buffer open here (baseline D6 / the S-defect): the throw happened before the try that completed it.
        var failure = new InvalidOperationException("at call");
        var fake = FakeWith(Issued("a-1", _pem));
        fake.FailOnCall = failure;

        Outcome result = await Run(fake);

        Assert.Same(failure, result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Empty(result.Buffer);
    }

    [Fact]
    public async Task FailureBeforeTheDownloadStarts_TheClientIsDisabled_BufferIsStillCompleted()
    {
        var fake = FakeWith(Issued("a-1", _pem));
        Outcome result = await Run(async () =>
        {
            var (plugin, client) = Make(fake);
            await client.Disable(); // test setup only: the old EnsureClientIsEnabled failure
            return (IAnyCAPlugin)plugin;
        });

        Assert.NotNull(result.Error);
        Assert.Equal("GCPCASClient is disabled", result.Error!.Message);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task Cancelled_BeforeTheCall_OperationCanceledException_NoCallToGcp_BufferCompleted()
    {
        // Old: the list request was still made and then stopped. Now the toolkit sees the token first and makes no call.
        var fake = FakeWith(Issued("a-1", _pem));
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Outcome result = await Run(fake, token: cts.Token);

        Assert.IsAssignableFrom<OperationCanceledException>(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Empty(result.Buffer);
        Assert.Empty(fake.Requests);
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Warning && l.Text.Contains("The operation was cancelled."));
    }

    [Fact]
    public async Task Cancelled_WhileReading_OperationCanceledException_BufferCompleted()
    {
        using var cts = new CancellationTokenSource();
        var fake = new ListFake();
        fake.Pages.Add(Page(Issued("a-1", _pem), Issued("a-2", _pem)));
        fake.Pages.Add(Page(Issued("b-1", _pem)));
        fake.OnPage = i => { if (i == 0) cts.Cancel(); };

        Outcome result = await Run(fake, token: cts.Token);

        Assert.IsAssignableFrom<OperationCanceledException>(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.DoesNotContain("b-1", result.Ids);
        Assert.Contains(result.Logs, l => l.Level == LogLevel.Warning && l.Text.Contains("cancel"));
    }

    [Fact]
    public async Task DisabledCa_ReturnsNormally_NoCallToGcp_BufferCompleted_NoErrorLine()
    {
        // Old: NullReferenceException (no client was built) and the buffer left open. Now the base class skips the run.
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(() => Make(fake, enabled: false).Plugin);

        Assert.Null(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Empty(result.Buffer);
        Assert.Empty(fake.Requests);
        Assert.DoesNotContain(result.Logs, l => l.Level == LogLevel.Error);
    }

    [Fact]
    public async Task BeforeInitialize_CaConfigurationException_NoCall_BufferCompleted()
    {
        var fake = FakeWith(Issued("a-1", _pem));

        Outcome result = await Run(() => Make(fake, initialize: false).Plugin);

        var error = Assert.IsType<Keyfactor.CAPlugin.Toolkit.Abstractions.CaConfigurationException>(result.Error);
        Assert.Equal("The plugin has not been configured.", error.Message);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task NullBuffer_ArgumentNullException_AsBefore_NoCall()
    {
        var fake = FakeWith(Issued("a-1", _pem));
        var (plugin, _) = Make(fake);

        var error = await Assert.ThrowsAsync<ArgumentNullException>(() => ((IAnyCAPlugin)plugin).Synchronize(null!, null, false, CancellationToken.None));

        Assert.Equal("blockingBuffer", error.ParamName);
        Assert.StartsWith("blockingBuffer cannot be null in Synchronize", error.Message);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task D33_RevocationDetailsWithoutATime_WholeSyncFails_AsBefore_NotFixed_EarlierRecordsDelivered_BufferCompleted()
    {
        // Defect D33 is not fixed in this run. The listing throws NullReferenceException for the record; the toolkit treats an
        // exception from the listing as a fault of the whole run (the old code did the same), so the later record is not delivered.
        var fake = FakeWith(
            Issued("ok-1", _pem),
            Issued("rev-no-time", _pem, revoked: new Certificate.Types.RevocationDetails()),
            Issued("ok-2", _pem));

        Outcome result = await Run(fake);

        Assert.IsType<NullReferenceException>(result.Error);
        Assert.True(result.Buffer.IsAddingCompleted);
        Assert.Equal(new[] { "ok-1" }, result.Ids);
    }

    // ---- bounded buffering --------------------------------------------------------------------------------------------------

    [Fact]
    public async Task SlowGateway_ASlowReaderSlowsTheListingDown_AllRecordsArriveInOrder_ThenTheBufferCompletes()
    {
        const int total = 700;
        var fake = new ListFake();
        for (int i = 0; i < total; i++)
        {
            fake.Pages.Add(Page(Issued($"c-{i:0000}", _pem)));
        }
        int pagesRead = 0;
        fake.OnPage = _ => Interlocked.Increment(ref pagesRead);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>(boundedCapacity: 2);
        var (plugin, _) = Make(fake);

        Task producer = Task.Run(() => ((IAnyCAPlugin)plugin).Synchronize(buffer, null, false, CancellationToken.None));

        // Nobody reads yet: the listing must stop well short of the end (the toolkit's queue is bounded; the old code was
        // bounded by the Gateway's buffer alone).
        await Task.Delay(1500);
        int readWhileStalled = Volatile.Read(ref pagesRead);
        Assert.False(producer.IsCompleted);
        Assert.InRange(readWhileStalled, 1, total - 1);

        var received = new List<string>();
        foreach (AnyCAPluginCertificate certificate in buffer.GetConsumingEnumerable())
        {
            received.Add(certificate.CARequestID);
        }
        await producer;

        Assert.Equal(Enumerable.Range(0, total).Select(i => $"c-{i:0000}").ToList(), received);
        Assert.True(buffer.IsAddingCompleted);
    }

    // ---- the toolkit's skip of unchanged records is not used ------------------------------------------------------------

    [Fact]
    public async Task TheGatewaysCertificateReader_IsNotConsulted_EveryListedRecordIsHandedOver()
    {
        // The toolkit can skip a record the Gateway already holds in the same status. For records that come from
        // ListCertificatesAsync it does not ask (found by running; the XML describes the skip only for listings that show
        // a status), so an incremental sync still hands every listed record over, as before.
        var reader = new HoldsEverything();
        var fake = FakeWith(Issued("a-1", _pem), Issued("a-2", _pem));
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        var (plugin, _) = Make(fake, reader: reader);

        await ((IAnyCAPlugin)plugin).Synchronize(buffer, new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), false, CancellationToken.None);

        Assert.Equal(new[] { "a-1", "a-2" }, buffer.Select(c => c.CARequestID).ToList());
        Assert.Empty(reader.Asked);
    }

    // ---- the key never reaches a message or a log line --------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverInAnExceptionMessageOrALogLine_OnAnyPath()
    {
        var failure = new RpcException(new Status(StatusCode.PermissionDenied, "denied"));
        var failing = FakeWith(Issued("a-1", _pem));
        failing.FailAfterLastPage = failure;
        var skipping = FakeWith(Issued("shape1", M4Support.Pki.Pem(_trailingBackslash)), Issued("a-1", _pem));

        var outcomes = new List<Outcome>
        {
            await Run(() => Make(FakeWith(Issued("a-1", _pem)), key: FakeKeyJson).Plugin),
            await Run(() => Make(failing, key: FakeKeyJson).Plugin),
            await Run(() => Make(skipping, key: FakeKeyJson).Plugin),
            await Run(() => Make(FakeWith(Issued("a-1", _pem)), enabled: false, key: FakeKeyJson).Plugin),
            await Run(() => Make(FakeWith(Issued("a-1", _pem)), key: FakeKeyJson, initialize: false).Plugin),
        };

        foreach (Outcome outcome in outcomes)
        {
            Assert.DoesNotContain(outcome.Logs, l => l.Text.Contains(KeyMarker));
            Assert.DoesNotContain(KeyMarker, outcome.Error?.ToString() ?? "");
        }
        Assert.Same(failure, outcomes[1].Error);
        Assert.NotEmpty(outcomes[0].Logs);
    }

    [Fact]
    public async Task FlowLines_TheBaseClassWritesTheFlow_TheOldPluginFlowAndFailureLinesAreGone()
    {
        var fake = FakeWith(Issued("a-1", _pem));
        Outcome ok = await Run(fake);
        var bad = new ListFake();
        bad.Pages.Add(Page(Issued("a-1", _pem)));
        bad.FailBeforePage[0] = new InvalidOperationException("boom");
        Outcome failed = await Run(bad);

        Assert.Contains(ok.Logs, l => l.Level == LogLevel.Information && l.Text.Contains("[synchronize:") && l.Text.EndsWith("begin"));
        Assert.Contains(ok.Logs, l => l.Level == LogLevel.Information && l.Text.Contains("Synchronization finished: seen=1 emitted=1 skipped=0"));
        Assert.DoesNotContain(ok.Logs, l => l.Text.Contains("Performing an incremental CA synchronization") || l.Text.Contains("Performing a full CA synchronization"));
        Assert.DoesNotContain(failed.Logs, l => l.Text.Contains("GCP CAS Synchronize task failed"));
        Assert.Contains(failed.Logs, l => l.Level == LogLevel.Error && l.Text.Contains("failed in step") && l.Text.Contains("boom"));
    }
}
