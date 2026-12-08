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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Core;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Microsoft.Extensions.Logging;
using PublicKey = Google.Cloud.Security.PrivateCA.V1.PublicKey;
using X509Extension = Google.Cloud.Security.PrivateCA.V1.X509Extension;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 5: new enrollment, renew, reissue and the renew-or-reissue decision run in the toolkit base class's
/// hooks. Every test calls the plugin the way the Gateway does, through <see cref="IAnyCAPlugin"/>, with the real client over
/// a fake gRPC client. Expected requests are written out field by field here (not computed by the builder). Where the
/// Gateway now receives something different from before, the baseline (section 14, 2026-12-03) lists it as Proposed.
/// </summary>
public class EnrollTests
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-9876543210";
    private const string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";
    private const string IssuedFor = "projects/test-project/locations/europe-west3/caPools/test-pool/certificates/abc-1";
    private const string IssuedMessage = "Certificate with ID " + IssuedFor + " has been issued";
    private const string LifetimeWarning = "CertificateLifetimeDays was not a whole number and was ignored; the default of 365 days was used.";
    private const string FixedId = "FIXED-ID";

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>Fake gRPC client: records every create request, answers with a canned certificate or fails, and notes any other call.</summary>
    private sealed class FakeCreate : CertificateAuthorityServiceClient
    {
        public string Pem { get; set; } = LeafPem.Value;
        public string ResponseId { get; set; } = "abc-1";
        public Exception? Failure { get; set; }
        public List<CreateCertificateRequest> Requests { get; } = new();
        public List<CancellationToken> Tokens { get; } = new();
        public List<string> OtherCalls { get; } = new();

        public override Task<Certificate> CreateCertificateAsync(CreateCertificateRequest request, CallSettings callSettings = null!)
        {
            Requests.Add(request);
            Tokens.Add(callSettings?.CancellationToken ?? CancellationToken.None);
            if (Failure != null)
            {
                return Task.FromException<Certificate>(Failure);
            }
            return Task.FromResult(new Certificate { CertificateName = M4Support.Name(ResponseId), PemCertificate = Pem });
        }

        public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
        {
            OtherCalls.Add("GetCertificate");
            return Task.FromResult(new Certificate());
        }

        public override Task<Certificate> RevokeCertificateAsync(RevokeCertificateRequest request, CallSettings callSettings = null!)
        {
            OtherCalls.Add("RevokeCertificate");
            return Task.FromResult(new Certificate());
        }
    }

    private static readonly Lazy<string> LeafPem = new(() =>
    {
        using X509Certificate2 leaf = M4Support.Pki.Make("leaf.example.test");
        return M4Support.Pki.Pem(leaf);
    });

    private static readonly Lazy<string> NormalCsr = new(() => MakeCsr("normal.example.test"));

    private static string MakeCsr(string cn, int rsaBits = 2048)
    {
        using var rsa = RSA.Create(rsaBits);
        return new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
    }

    private static string MakeEcCsr(ECCurve curve)
    {
        using var ec = ECDsa.Create(curve);
        return new CertificateRequest("CN=ec.example.test", ec, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    private static string Lf(string text) => text.Replace("\r\n", "\n");

    private static IAnyCAPlugin Plugin(FakeCreate fake, bool enabled = true, string? key = null, string caId = "")
    {
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, caId) };
        var data = new Dictionary<string, object>
        {
            ["LocationId"] = M4Support.Location,
            ["ProjectId"] = M4Support.Project,
            ["CAPool"] = M4Support.Pool,
            ["Enabled"] = enabled,
        };
        if (caId.Length > 0) data["CAId"] = caId;
        if (key != null) data["ServiceAccountKey"] = key;
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new Provider(data), null!);
        return gateway;
    }

    private static EnrollmentProductInfo Product(string id = "Default", Dictionary<string, string>? parameters = null)
        => new() { ProductID = id, ProductParameters = parameters ?? new Dictionary<string, string>() };

    private static Task<EnrollmentResult> Enroll(IAnyCAPlugin plugin, string? csr = null, string? subject = "", Dictionary<string, string[]>? san = null,
        EnrollmentProductInfo? product = null, RequestFormat format = RequestFormat.PKCS10, EnrollmentType type = EnrollmentType.New)
        => plugin.Enroll(csr ?? NormalCsr.Value, subject!, san!, product ?? Product(), format, type);

    /// <summary>The request the old code built, written field by field.</summary>
    private static CreateCertificateRequest Expected(string csrText, Subject? subject = null, SubjectAltNames? san = null, string? template = null,
        int days = 365, X509Extension[]? extensions = null, string? issuingCa = null)
    {
        var config = new CertificateConfig
        {
            SubjectConfig = new CertificateConfig.Types.SubjectConfig { Subject = subject, SubjectAltName = san },
            PublicKey = new PublicKey { Format = PublicKey.Types.KeyFormat.Pem, Key = ByteString.CopyFromUtf8(csrText) },
            X509Config = new X509Parameters(),
        };
        if (extensions != null) config.X509Config.AdditionalExtensions.AddRange(extensions);
        var certificate = new Certificate { Lifetime = Duration.FromTimeSpan(TimeSpan.FromDays(days)), Config = config };
        if (template != null) certificate.CertificateTemplate = $"projects/{M4Support.Project}/locations/{M4Support.Location}/certificateTemplates/{template}";
        var request = new CreateCertificateRequest
        {
            Parent = $"projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}",
            CertificateId = FixedId,
            Certificate = certificate,
        };
        if (issuingCa != null) request.IssuingCertificateAuthorityId = issuingCa;
        return request;
    }

    private static byte[] SentBytes(FakeCreate fake)
    {
        CreateCertificateRequest sent = Assert.Single(fake.Requests).Clone();
        Assert.True(Guid.TryParse(sent.CertificateId, out _), "certificate_id is a new GUID per request");
        sent.CertificateId = FixedId;
        return sent.ToByteArray();
    }

    private static X509Extension Extension(int[] oid, params byte[] value)
    {
        var e = new X509Extension { ObjectId = new ObjectId(), Value = ByteString.CopyFrom(value) };
        e.ObjectId.ObjectIdPath.AddRange(oid);
        return e;
    }

    // ---- success, every enrollment type -----------------------------------------------------------------------------------

    [Theory]
    [InlineData(EnrollmentType.New)]
    [InlineData(EnrollmentType.Renew)]
    [InlineData(EnrollmentType.Reissue)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    [InlineData(EnrollmentType.AlternateSSL)]
    public async Task Success_EveryEnrollmentType_GatewayReceivesTheSameResultAsBefore(EnrollmentType type)
    {
        // Before: the type only named the flow; every type created a new certificate and returned this result.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), type: type);

        Assert.Equal(40, result.Status);
        Assert.Equal("abc-1", result.CARequestID);
        Assert.Equal(IssuedMessage, result.StatusMessage);
        Assert.Equal(LeafPem.Value, result.Certificate);
        Assert.Null(result.EnrollmentContext);
        Assert.Single(fake.Requests);
        Assert.Empty(fake.OtherCalls);
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData(EnrollmentType.Renew)]
    [InlineData(EnrollmentType.Reissue)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    public async Task RenewAndReissue_ArePlainNewEnrollments_ThePriorSerialIsIgnoredAndNothingIsRevoked(EnrollmentType type)
    {
        // Decided (Q6): a new certificate is created, the old one is left valid, no prior-serial logic.
        var fake = new FakeCreate();
        var parameters = new Dictionary<string, string> { ["PriorCertSN"] = "0A1B2C", ["CertificateLifetimeDays"] = "30" };

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", parameters), type: type);

        Assert.Equal(40, result.Status);
        Assert.Equal(IssuedMessage, result.StatusMessage);
        Assert.Empty(fake.OtherCalls);
        Assert.Equal(Expected(NormalCsr.Value, days: 30).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public void TheToolkitIsTold_RenewAndReissueAreOffered()
    {
        var plugin = new GCPCASCAPlugin();

        Assert.True(plugin.Capabilities.HasFlag(PluginCapabilities.Renew));
        Assert.True(plugin.Capabilities.HasFlag(PluginCapabilities.Reissue));
    }

    [Fact]
    public async Task EachEnrollmentCreatesANewCertificateId_NoIdIsReused()
    {
        var fake = new FakeCreate();
        IAnyCAPlugin plugin = Plugin(fake);

        await Enroll(plugin, type: EnrollmentType.New);
        await Enroll(plugin, type: EnrollmentType.Renew);
        await Enroll(plugin, type: EnrollmentType.Reissue);

        Assert.Equal(3, fake.Requests.Select(r => r.CertificateId).Distinct().Count());
    }

    // ---- the certificate text (Q22) ---------------------------------------------------------------------------------------

    [Theory]
    [InlineData("lf")]
    [InlineData("crlf")]
    [InlineData("no-final-newline")]
    [InlineData("text-before")]
    public async Task TheCertificateTextIsHandedOverByteForByte_PemWithHeaders_AsGcpSentIt(string shape)
    {
        string lf = Lf(LeafPem.Value);
        string text = shape switch
        {
            "lf" => lf,
            "crlf" => lf.Replace("\n", "\r\n"),
            "no-final-newline" => lf.TrimEnd(),
            _ => "issued by test\n" + lf,
        };
        var fake = new FakeCreate { Pem = text };

        EnrollmentResult result = await Enroll(Plugin(fake));

        Assert.Equal(40, result.Status);
        Assert.Equal(text, result.Certificate);
    }

    [Fact]
    public async Task TwoEnrollmentsAtOnce_EachGetsItsOwnCertificateText()
    {
        using X509Certificate2 first = M4Support.Pki.Make("one.example.test");
        using X509Certificate2 second = M4Support.Pki.Make("two.example.test");
        string pemOne = M4Support.Pki.Pem(first), pemTwo = M4Support.Pki.Pem(second);
        var fakeOne = new FakeCreate { Pem = pemOne, ResponseId = "one" };
        var fakeTwo = new FakeCreate { Pem = pemTwo, ResponseId = "two" };
        IAnyCAPlugin pluginOne = Plugin(fakeOne), pluginTwo = Plugin(fakeTwo);

        EnrollmentResult[] results = await Task.WhenAll(
            Task.Run(() => Enroll(pluginOne)), Task.Run(() => Enroll(pluginTwo)),
            Task.Run(() => Enroll(pluginOne)), Task.Run(() => Enroll(pluginTwo)));

        Assert.Equal(new[] { pemOne, pemTwo, pemOne, pemTwo }, results.Select(r => r.Certificate));
        Assert.Equal(new[] { "one", "two", "one", "two" }, results.Select(r => r.CARequestID));
    }

    [Fact]
    public async Task ACertificateTextTheBaseClassCannotRead_IsRefusedAfterTheCertificateWasCreated_Proposed()
    {
        // Before: whatever GCP sent was handed over untouched. The base class reads the text first and throws CaPluginException
        // out of Enroll (not a FAILED result), after GCP has created the certificate. GCP sends a certificate, so none is expected.
        var fake = new FakeCreate { Pem = "this is not a certificate" };

        Exception? failure = await Record.ExceptionAsync(() => Enroll(Plugin(fake)));

        Assert.NotNull(failure);
        Assert.Equal("The CA returned certificate data that is neither PEM nor base64.", failure!.Message);
        Assert.Single(fake.Requests);
    }

    // ---- the request sent to Google: exact bytes ---------------------------------------------------------------------------

    [Theory]
    [InlineData("lf")]
    [InlineData("crlf")]
    [InlineData("no-final-newline")]
    [InlineData("body-only")]
    [InlineData("text-before")]
    public async Task TheCsrTextIsSentExactlyAsTheGatewaySuppliedIt(string shape)
    {
        string lf = Lf(NormalCsr.Value);
        string csr = shape switch
        {
            "lf" => lf,
            "crlf" => lf.Replace("\n", "\r\n"),
            "no-final-newline" => lf.TrimEnd(),
            "body-only" => string.Concat(lf.Split('\n').Where(l => !l.StartsWith("-----"))),
            _ => "# a comment\n" + lf,
        };
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), csr: csr);

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(csr).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Subject_AllEightKnownTypes_AreMappedAsBefore()
    {
        var fake = new FakeCreate();
        string subject = "CN=a.example.com, O=Acme, OU=Eng, L=Berlin, ST=BE, C=DE, STREET=1 Main, PC=10115";

        await Enroll(Plugin(fake), subject: subject);

        var expected = new Subject
        {
            CommonName = "a.example.com", Organization = "Acme", OrganizationalUnit = "Eng", Locality = "Berlin",
            Province = "BE", CountryCode = "DE", StreetAddress = "1 Main", PostalCode = "10115",
        };
        Assert.Equal(Expected(NormalCsr.Value, subject: expected).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Subject_LowerCaseKeysAndBlanks_AreNormalizedAsBefore()
    {
        var fake = new FakeCreate();

        await Enroll(Plugin(fake), subject: "cn = a.example.com ,o= Acme");

        Assert.Equal(Expected(NormalCsr.Value, subject: new Subject { CommonName = "a.example.com", Organization = "Acme" }).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Subject_EscapedCommaAndQuotes_AreStillSplitTheOldWay_NotFixed_S7()
    {
        // S7 is open (Q17): the old parser splits on every comma, so the organization loses its tail. Unchanged on purpose.
        var fake = new FakeCreate();

        await Enroll(Plugin(fake), subject: "CN=a, O=Acme\\, Inc");

        Assert.Equal(Expected(NormalCsr.Value, subject: new Subject { CommonName = "a", Organization = "Acme\\" }).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Subject_UnknownTypesAreDroppedAsBefore_S7()
    {
        var fake = new FakeCreate();

        await Enroll(Plugin(fake), subject: "CN=a, E=a@b.c, DC=x, SERIALNUMBER=1");

        Assert.Equal(Expected(NormalCsr.Value, subject: new Subject { CommonName = "a" }).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Subject_NullEmptyOrBlank_IsLeftOut(string? subject)
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), subject: subject);

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData("Dns Name", "dns")]
    [InlineData("dnsName", "dns")]
    [InlineData("DNS", "dns")]
    [InlineData("Email", "email")]
    [InlineData("rfc822Name", "email")]
    [InlineData("URI", "uri")]
    [InlineData("uniformResourceIdentifier", "uri")]
    [InlineData("IP Address", "ip")]
    [InlineData("ipAddress", "ip")]
    [InlineData("userPrincipalName", "ip")] // S8: the key contains "ip", so the old parser treats it as an IP address. Not fixed (Q17).
    [InlineData("description", "ip")]       // S8, same reason.
    [InlineData("Other", "none")]
    [InlineData("directoryName", "none")]
    public async Task SubjectAltNames_EachKeySpelling_GoesWhereTheOldParserPutIt(string key, string kind)
    {
        var fake = new FakeCreate();
        var san = new Dictionary<string, string[]> { [key] = new[] { "v1.example.com", "v2" } };

        EnrollmentResult result = await Enroll(Plugin(fake), san: san);

        var expected = new SubjectAltNames();
        switch (kind)
        {
            case "dns": expected.DnsNames.AddRange(new[] { "v1.example.com", "v2" }); break;
            case "email": expected.EmailAddresses.AddRange(new[] { "v1.example.com", "v2" }); break;
            case "uri": expected.Uris.AddRange(new[] { "v1.example.com", "v2" }); break;
            case "ip": expected.IpAddresses.AddRange(new[] { "v1.example.com", "v2" }); break;
        }
        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value, san: expected).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task SubjectAltNames_MixedTypes_DuplicatesAndCaseKept_NothingNormalized()
    {
        // The toolkit's SanSet would remove duplicates and validate addresses; the plugin gets the dictionary as the Gateway sent it.
        var fake = new FakeCreate();
        var san = new Dictionary<string, string[]>
        {
            ["Dns Name"] = new[] { "A.example.com", "a.example.com" },
            ["Email"] = new[] { "u@x.test" },
            ["URI"] = new[] { "https://x.test/" },
            ["IP Address"] = new[] { "10.0.0.1", "not-an-ip" },
        };

        EnrollmentResult result = await Enroll(Plugin(fake), san: san);

        var expected = new SubjectAltNames();
        expected.DnsNames.AddRange(new[] { "A.example.com", "a.example.com" });
        expected.EmailAddresses.Add("u@x.test");
        expected.Uris.Add("https://x.test/");
        expected.IpAddresses.AddRange(new[] { "10.0.0.1", "not-an-ip" });
        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value, san: expected).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task SubjectAltNames_KeysThatDifferOnlyInCase_AreBothKept()
    {
        var fake = new FakeCreate();
        var san = new Dictionary<string, string[]> { ["Dns Name"] = new[] { "a" }, ["dns name"] = new[] { "b" } };

        await Enroll(Plugin(fake), san: san);

        var expected = new SubjectAltNames();
        expected.DnsNames.AddRange(new[] { "a", "b" });
        Assert.Equal(Expected(NormalCsr.Value, san: expected).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task SubjectAltNames_NullEmptyAndBlankValues_AreLeftOut_AndNoSanMeansNoSanConfig()
    {
        var fake = new FakeCreate();
        var san = new Dictionary<string, string[]> { ["Dns Name"] = new string[0], ["Email"] = null!, ["URI"] = new[] { " ", "" } };

        EnrollmentResult result = await Enroll(Plugin(fake), san: san);

        // Only an empty list of names is built when a type has values that are all blank.
        var expected = new SubjectAltNames();
        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value, san: expected).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task SubjectAltNames_NullAndEmptyDictionary_AreSentWithoutSans()
    {
        var fakeNull = new FakeCreate();
        var fakeEmpty = new FakeCreate();

        await Enroll(Plugin(fakeNull), san: null);
        await Enroll(Plugin(fakeEmpty), san: new Dictionary<string, string[]>());

        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fakeNull));
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fakeEmpty));
    }

    [Fact]
    public async Task Template_AnIdOtherThanDefault_IsSentAsTheTemplatePath_AndDefaultMeansNone()
    {
        var withTemplate = new FakeCreate();
        var withDefault = new FakeCreate();

        await Enroll(Plugin(withTemplate), product: Product("tmpl1"));
        await Enroll(Plugin(withDefault), product: Product("Default"));

        Assert.Equal(Expected(NormalCsr.Value, template: "tmpl1").ToByteArray(), SentBytes(withTemplate));
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(withDefault));
    }

    [Fact]
    public async Task Template_AnIdThePluginDoesNotOffer_IsNotRefusedByThePlugin_ProductIdsStayEmptyUntilRun7()
    {
        // ProductIds is empty (run 7), so the base class's product check is skipped, as the old code never checked either.
        // GCP is asked for the template and answers; here the fake answers.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("does-not-exist"));

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value, template: "does-not-exist").ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Template_DefaultInOtherCase_IsATemplateNamedDefault_AsBefore()
    {
        var fake = new FakeCreate();

        await Enroll(Plugin(fake), product: Product("default"));

        Assert.Equal(Expected(NormalCsr.Value, template: "default").ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task IssuingCa_SetWhenTheConnectionHasACAId_AndAbsentWhenItDoesNot()
    {
        var withCa = new FakeCreate();
        var withoutCa = new FakeCreate();

        await Enroll(Plugin(withCa, caId: "my-ca"));
        await Enroll(Plugin(withoutCa));

        Assert.Equal(Expected(NormalCsr.Value, issuingCa: "my-ca").ToByteArray(), SentBytes(withCa));
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(withoutCa));
        Assert.Equal("", withoutCa.Requests[0].IssuingCertificateAuthorityId);
    }

    [Fact]
    public async Task EverythingAtOnce_SubjectSansTemplateLifetimeExtensionsAndCa()
    {
        var fake = new FakeCreate();
        var parameters = new Dictionary<string, string>
        {
            ["CertificateLifetimeDays"] = "30",
            ["ExtensionData-1.2.3.4"] = "AQID",
        };
        var san = new Dictionary<string, string[]> { ["Dns Name"] = new[] { "a.example.com", "b.example.com" } };

        EnrollmentResult result = await Enroll(Plugin(fake, caId: "my-ca"), subject: "CN=a", san: san, product: Product("tmpl1", parameters), type: EnrollmentType.Renew);

        var expectedSan = new SubjectAltNames();
        expectedSan.DnsNames.AddRange(new[] { "a.example.com", "b.example.com" });
        Assert.Equal(40, result.Status);
        Assert.Equal(
            Expected(NormalCsr.Value, subject: new Subject { CommonName = "a" }, san: expectedSan, template: "tmpl1", days: 30,
                extensions: new[] { Extension(new[] { 1, 2, 3, 4 }, 1, 2, 3) }, issuingCa: "my-ca").ToByteArray(),
            SentBytes(fake));
    }

    // ---- ExtensionData parameters (S9: unchanged) ---------------------------------------------------------------------------

    [Fact]
    public async Task ExtensionData_TwoExtensions_AreAddedInTheOrderGiven_NonCritical()
    {
        var fake = new FakeCreate();
        var parameters = new Dictionary<string, string>
        {
            ["ExtensionData-1.2.3.4"] = "AQID",
            ["ExtensionData-1.3.6.1.4.1.311.20.2"] = "BAIAZQ==",
        };

        await Enroll(Plugin(fake), product: Product("Default", parameters));

        Assert.Equal(
            Expected(NormalCsr.Value, extensions: new[]
            {
                Extension(new[] { 1, 2, 3, 4 }, 1, 2, 3),
                Extension(new[] { 1, 3, 6, 1, 4, 1, 311, 20, 2 }, 4, 2, 0, 101),
            }).ToByteArray(),
            SentBytes(fake));
    }

    [Theory]
    [InlineData("ExtensionData-2.5.29.17", "AQID")]  // the SAN OID is skipped on purpose (CHANGELOG 1.3.2)
    [InlineData("ExtensionData-1.2.3.4", "***")]     // bad base64: logged and dropped
    [InlineData("ExtensionData-1.2.3.4", null)]      // null value: dropped
    [InlineData("ExtensionData-a.b.c", "AQID")]      // bad OID: dropped
    [InlineData("ExtensionData", "AQID")]            // no dash: the whole key is the OID, which fails to parse: dropped
    [InlineData("extensiondata-1.2.3.4", "AQID")]    // the prefix match is case-sensitive: not an extension
    [InlineData("ExtensionData-1.4294967296", "AQID")] // an arc above Int32.MaxValue cannot be sent: dropped
    [InlineData("Whatever", "x")]
    public async Task ExtensionData_ThingsThatAreDropped_StillIssue_AndSendNoExtension(string name, string? value)
    {
        var fake = new FakeCreate();
        var parameters = new Dictionary<string, string> { [name] = value! };

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", parameters));

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task NullProductParameters_AreFine_AsBefore()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: new EnrollmentProductInfo { ProductID = "Default", ProductParameters = null! });

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fake));
    }

    // ---- the lifetime (Decided, Q16) ---------------------------------------------------------------------------------------

    [Theory]
    [InlineData("200", 200)]
    [InlineData("1", 1)]
    [InlineData(" 40 ", 40)]
    [InlineData("+7", 7)]
    public async Task Lifetime_AWholeNumber_IsUsed_AndTheMessageIsUnchanged(string value, int days)
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = value }));

        Assert.Equal(40, result.Status);
        Assert.Equal(IssuedMessage, result.StatusMessage);
        Assert.Equal(Expected(NormalCsr.Value, days: days).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("30.5")]
    [InlineData("1e3")]
    [InlineData("٣")] // an Arabic-Indic digit: not a whole number to int.TryParse
    [InlineData(null)]
    public async Task Lifetime_NotAWholeNumber_KeepsThe365DayDefault_AndTheRequesterIsTold(string? value)
    {
        // Before: int.TryParse overwrote the default, so the request carried a lifetime of 0 days (S1). By design the request
        // bytes differ from the old ones in exactly that field, and the result message gains the warning.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = value! }));

        Assert.Equal(40, result.Status);
        Assert.Equal(IssuedMessage + ". " + LifetimeWarning, result.StatusMessage);
        Assert.Equal(Expected(NormalCsr.Value, days: 365).ToByteArray(), SentBytes(fake));
        Assert.Equal(Duration.FromTimeSpan(TimeSpan.FromDays(365)), fake.Requests[0].Certificate.Lifetime);
    }

    [Fact]
    public async Task Lifetime_TheWarningNeverRepeatsTheValueTheRequesterTyped()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = "<script>marker-9</script>" }));

        Assert.Equal(40, result.Status);
        Assert.DoesNotContain("marker-9", result.StatusMessage);
        Assert.Contains(LifetimeWarning, result.StatusMessage);
    }

    [Theory]
    [InlineData(EnrollmentType.New)]
    [InlineData(EnrollmentType.Renew)]
    [InlineData(EnrollmentType.Reissue)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    public async Task Lifetime_TheWarningReachesTheGatewayForEveryEnrollmentType(EnrollmentType type)
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = "abc" }), type: type);

        Assert.EndsWith(LifetimeWarning, result.StatusMessage);
    }

    [Fact]
    public async Task Lifetime_TheKeyIsMatchedInExactCase_AsBefore()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["certificatelifetimedays"] = "10" }));

        Assert.Equal(IssuedMessage, result.StatusMessage);
        Assert.Equal(Expected(NormalCsr.Value, days: 365).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task Lifetime_TheWarningIsOnlyOnAnIssuedResult_AFailedResultKeepsItsOwnText()
    {
        var fake = new FakeCreate { Failure = new RpcException(new Status(StatusCode.PermissionDenied, "no access")) };

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = "abc" }));

        Assert.Equal(11, result.Status);
        Assert.Equal("RPC Error: no access", result.StatusMessage);
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("-5", -5)]
    public async Task Lifetime_ZeroAndNegativeWholeNumbers_AreStillSentAsTheyAre_ProposedNotChanged(string value, int days)
    {
        // What GCP does with a zero or negative lifetime is UNVERIFIED. Unchanged on purpose (Proposed row).
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = value }));

        Assert.Equal(40, result.Status);
        Assert.Equal(IssuedMessage, result.StatusMessage);
        Assert.Equal(Expected(NormalCsr.Value, days: days).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData("99999999")]
    [InlineData("2147483647")]
    public async Task Lifetime_AHugeWholeNumber_StillFailsWithTheTimeSpanText_D31(string value)
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), product: Product("Default", new() { ["CertificateLifetimeDays"] = value }));

        Assert.Equal(11, result.Status);
        Assert.StartsWith("Unexpected error: ", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    // ---- the outcomes -------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(StatusCode.PermissionDenied, "The caller does not have permission")]
    [InlineData(StatusCode.NotFound, "template not found")]
    [InlineData(StatusCode.InvalidArgument, "bad lifetime")]
    [InlineData(StatusCode.Unavailable, "try again")]
    [InlineData(StatusCode.AlreadyExists, "certificate exists")]
    public async Task RpcException_GatewayReceivesFailed11_WithTheOldRpcErrorText(StatusCode code, string detail)
    {
        var fake = new FakeCreate { Failure = new RpcException(new Status(code, detail)) };

        EnrollmentResult result = await Enroll(Plugin(fake));

        Assert.Equal(11, result.Status);
        Assert.Equal("RPC Error: " + detail, result.StatusMessage);
        Assert.Null(result.CARequestID);
        Assert.Null(result.Certificate);
        Assert.Single(fake.Requests);
    }

    [Fact]
    public async Task AnyOtherException_GatewayReceivesFailed11_WithTheOldUnexpectedErrorText()
    {
        var fake = new FakeCreate { Failure = new InvalidOperationException("boom") };

        EnrollmentResult result = await Enroll(Plugin(fake));

        Assert.Equal(11, result.Status);
        Assert.Equal("Unexpected error: boom", result.StatusMessage);
        Assert.Null(result.CARequestID);
        Assert.Null(result.Certificate);
    }

    [Fact]
    public async Task Cancelled_GatewayReceives100_WithTheOldText()
    {
        // Reached only when Google reports a cancellation: IAnyCAPlugin gives Enroll no token (D5).
        var fake = new FakeCreate { Failure = new OperationCanceledException() };

        EnrollmentResult result = await Enroll(Plugin(fake));

        Assert.Equal(100, result.Status);
        Assert.Equal("Certificate enrollment was canceled.", result.StatusMessage);
        Assert.Null(result.CARequestID);
        Assert.Null(result.Certificate);
    }

    [Fact]
    public async Task TheCallToGoogleCarriesNoCancellableToken_BecauseTheInterfaceGivesNone()
    {
        var fake = new FakeCreate();

        await Enroll(Plugin(fake));

        Assert.False(Assert.Single(fake.Tokens).CanBeCanceled);
    }

    [Fact]
    public async Task NoSummaryIsAppended_AnyMessageIsExactlyTheOldText()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake));

        Assert.DoesNotContain("[operation=", result.StatusMessage);
        Assert.DoesNotContain("elapsed=", result.StatusMessage);
    }

    [Fact]
    public async Task DisabledCa_GatewayReceivesFailed11_WithTheToolkitsRefusal_NoCallToGcp_Proposed()
    {
        // Before: NullReferenceException thrown (no client was built, S3). Now a FAILED result with the base class's text.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake, enabled: false));

        Assert.Equal(11, result.Status);
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task BeforeInitialize_GatewayReceivesFailed11_WithTheToolkitsSummaryText_Proposed()
    {
        // Before: NullReferenceException thrown. Unlike ping, get-record, revoke and sync (which throw CaConfigurationException),
        // the base class turns this fault into a FAILED result for enrollment, with its step-aware text (it is not switched off by AppendEnrollSummary).
        IAnyCAPlugin plugin = new GCPCASCAPlugin();

        EnrollmentResult result = await Enroll(plugin);

        Assert.Equal(11, result.Status);
        Assert.Equal("operation=enroll; step=start; code=CaConfigurationException; detail=The plugin has not been configured.", result.StatusMessage);
    }

    [Theory]
    [InlineData("not a csr")]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ABadCsr_IsRefusedBeforeGcpIsCalled_Proposed(string csr)
    {
        // Before: the text was sent to GCP in public_key; what GCP answered is UNVERIFIED (Q7). The CSR is never parsed by the old code.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), csr: csr);

        Assert.Equal(11, result.Status);
        Assert.StartsWith("The certificate request is not readable: ", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task ANullCsr_IsRefusedBeforeGcpIsCalled_Proposed()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Plugin(fake).Enroll(null!, "", null!, Product(), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal(11, result.Status);
        Assert.StartsWith("The certificate request is not readable: ", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task ACsrWhoseSignatureDoesNotVerify_IsRefusedBeforeGcpIsCalled_Proposed()
    {
        // Before: sent to GCP unchecked. The base class verifies the signature and has no switch for it.
        string lf = Lf(NormalCsr.Value);
        string[] lines = lf.TrimEnd().Split('\n');
        byte[] der = Convert.FromBase64String(string.Concat(lines.Skip(1).Take(lines.Length - 2)));
        der[^1] ^= 0xFF;
        string tampered = "-----BEGIN CERTIFICATE REQUEST-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n") + "\n-----END CERTIFICATE REQUEST-----\n";
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), csr: tampered);

        Assert.Equal(11, result.Status);
        Assert.Empty(fake.Requests);
        Assert.Equal("The certificate request is invalid or its signature does not verify.", result.StatusMessage);
    }

    [Fact]
    public async Task ACertificateSentAsTheCsr_IsRefusedBeforeGcpIsCalled_Proposed()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), csr: LeafPem.Value);

        Assert.Equal(11, result.Status);
        Assert.Equal("The certificate request is not readable: Expected a certificate request but found a 'CERTIFICATE' block. (Parameter 'input')", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Theory]
    [InlineData("=a", "'' is not an attribute type.")]
    [InlineData("CN=\"unterminated", "a quoted value is not closed.")]
    [InlineData("CN=a\\", "the text ends with a backslash.")]
    [InlineData("CN=x,E", "an attribute has no '='.")]
    [InlineData("just text", "an attribute has no '='.")]
    public async Task ASubjectTheToolkitCannotParse_IsRefusedBeforeGcpIsCalled_Proposed(string subject, string reason)
    {
        // Before: the old parser dropped the part it could not read and issued (an empty subject for "just text").
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), subject: subject);

        Assert.Equal(11, result.Status);
        Assert.Equal($"The subject '{subject}' is not a valid distinguished name: {reason}", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Theory]
    [InlineData("CN=a,")]
    [InlineData("CN=a,,O=b")]
    [InlineData("CN=")]
    [InlineData("CN=a, b=")]
    [InlineData("CN=a;O=b")]
    [InlineData("CN=a+O=b")]
    [InlineData("CN=a\\2Cb")]
    [InlineData("CN=a,O=b,O=c")]
    [InlineData("CN=über")]
    public async Task ASubjectTheToolkitCanParse_StillIssuesWithTheOldParsersRequest(string subject)
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), subject: subject);

        Assert.Equal(40, result.Status);
        Assert.Single(fake.Requests);
    }

    [Fact]
    public async Task ASubjectWithAPartThatHasNoEquals_IsRefusedBeforeGcpIsCalled_Proposed()
    {
        // Before: the old parser dropped the part "b" and issued with CN=a. The base class parses the subject first and refuses it.
        // Its message repeats the subject text.
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), subject: "CN=a, b");

        Assert.Equal(11, result.Status);
        Assert.Equal("The subject 'CN=a, b' is not a valid distinguished name: an attribute has no '='.", result.StatusMessage);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task ASubjectWithUnsupportedRdnTypes_StillIssues_TheTypesAreDroppedAsBefore()
    {
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), subject: "CN=a, E=a@b.c, DC=x, SERIALNUMBER=1, UID=u");

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value, subject: new Subject { CommonName = "a" }).ToByteArray(), SentBytes(fake));
    }

    [Theory]
    [InlineData(RequestFormat.AUTO)]
    [InlineData(RequestFormat.KEYGEN)]
    [InlineData(RequestFormat.CMS)]
    [InlineData(RequestFormat.CMC)]
    public async Task ARequestFormatOtherThanPkcs10_IsThrownBeforeAnyCall_AsBefore(RequestFormat format)
    {
        var fake = new FakeCreate();

        Exception? failure = await Record.ExceptionAsync(() => Enroll(Plugin(fake), format: format));

        Assert.Equal(typeof(Exception), failure!.GetType());
        Assert.Equal($"Unsupported CSR format: {format}", failure.Message);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task ANullProductInfo_IsNowIssuedAsDefault_Proposed()
    {
        // Before: NullReferenceException thrown by the builder, before any call. The base class lets a null product through.
        // The Gateway never sends one (UNVERIFIED).
        var fake = new FakeCreate();

        EnrollmentResult result = await Plugin(fake).Enroll(NormalCsr.Value, "", null!, null!, RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal(40, result.Status);
        Assert.Equal(Expected(NormalCsr.Value).ToByteArray(), SentBytes(fake));
    }

    [Fact]
    public async Task ARemovedWeakKeyRule_NoKeyIsRefused_AsBefore()
    {
        // KeyPolicy is empty, so a 1024-bit key is not refused by the plugin (the old code never looked at the key).
        var fake = new FakeCreate();

        EnrollmentResult result = await Enroll(Plugin(fake), csr: MakeCsr("weak.example.test", 1024));

        Assert.Equal(40, result.Status);
        Assert.Single(fake.Requests);
    }

    [Fact]
    public async Task OtherKeyTypesAreAccepted_Rsa4096_EcP256_EcP384()
    {
        var fake = new FakeCreate();
        IAnyCAPlugin plugin = Plugin(fake);

        foreach (string csr in new[] { MakeCsr("big.example.test", 4096), MakeEcCsr(ECCurve.NamedCurves.nistP256), MakeEcCsr(ECCurve.NamedCurves.nistP384) })
        {
            EnrollmentResult result = await Enroll(plugin, csr: csr);
            Assert.Equal(40, result.Status);
        }

        Assert.Equal(3, fake.Requests.Count);
    }

    // ---- through the base type (not the Gateway's path) ---------------------------------------------------------------------

    [Fact]
    public async Task WhenTheShimIsBypassed_TheParametersComeFromTheContext_AndTheCertificateIsBase64Der()
    {
        // Calling the base class's own Enroll (the Gateway never does: it reaches the plugin's Enroll) shows what the shim is for.
        var fake = new FakeCreate();
        IAnyCAPlugin plugin = Plugin(fake);
        var baseTyped = (Keyfactor.CAPlugin.Toolkit.Gateway.CAPluginBase<GCPCASConfig>)plugin;

        EnrollmentResult result = await baseTyped.Enroll(NormalCsr.Value, "", null!, Product("Default", new() { ["CertificateLifetimeDays"] = "7" }), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal(40, result.Status);
        Assert.DoesNotContain("BEGIN CERTIFICATE", result.Certificate);
        Assert.NotEqual(LeafPem.Value, result.Certificate);
        Assert.Equal(Expected(NormalCsr.Value, days: 7).ToByteArray(), SentBytes(fake));
    }

    // ---- the secret and the logs --------------------------------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAMessageOrALogLine_OnAnyEnrollPath()
    {
        var messages = new List<string>();
        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            EnrollmentResult ok = await Enroll(Plugin(new FakeCreate(), key: FakeKeyJson));
            messages.Add(ok.StatusMessage + ok.CARequestID + ok.Certificate);

            EnrollmentResult rpc = await Enroll(Plugin(new FakeCreate { Failure = new RpcException(new Status(StatusCode.Internal, "server said no")) }, key: FakeKeyJson));
            messages.Add(rpc.StatusMessage);

            EnrollmentResult other = await Enroll(Plugin(new FakeCreate { Failure = new InvalidOperationException("boom") }, key: FakeKeyJson));
            messages.Add(other.StatusMessage);

            EnrollmentResult disabled = await Enroll(Plugin(new FakeCreate(), enabled: false, key: FakeKeyJson));
            messages.Add(disabled.StatusMessage);

            EnrollmentResult badCsr = await Enroll(Plugin(new FakeCreate(), key: FakeKeyJson), csr: "not a csr");
            messages.Add(badCsr.StatusMessage);

            EnrollmentResult warned = await Enroll(Plugin(new FakeCreate(), key: FakeKeyJson), product: Product("Default", new() { ["CertificateLifetimeDays"] = "abc" }));
            messages.Add(warned.StatusMessage);

            Exception? format = await Record.ExceptionAsync(() => Enroll(Plugin(new FakeCreate(), key: FakeKeyJson), format: RequestFormat.CMS));
            messages.Add(format!.ToString());
        });

        Assert.NotEmpty(logs);
        Assert.DoesNotContain(messages, m => m.Contains(KeyMarker));
        Assert.DoesNotContain(logs, l => l.Text.Contains(KeyMarker));
    }

    [Fact]
    public async Task NoCsrText_AppearsInAnyLogLine_AtAnyLevel_OnAnyEnrollPath()
    {
        // Trace is captured as well: the builder wrote the raw CSR at Trace before this run (AGENTS rule 7).
        string csr = MakeCsr("log-check.example.test");
        string[] bodyLines = Lf(csr).Split('\n').Where(l => l.Length > 30 && !l.StartsWith("-----")).ToArray();
        string bodyBase64 = string.Concat(bodyLines);
        string csrAsByteArray = string.Join(",", System.Text.Encoding.UTF8.GetBytes(csr).Take(24));

        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            await Enroll(Plugin(new FakeCreate()), csr: csr, subject: "CN=a", san: new() { ["Dns Name"] = new[] { "x.example.com" } },
                product: Product("tmpl1", new() { ["ExtensionData-1.2.3.4"] = "AQID", ["CertificateLifetimeDays"] = "20" }));
            await Enroll(Plugin(new FakeCreate { Failure = new RpcException(new Status(StatusCode.Internal, "server said no")) }), csr: csr);
            await Enroll(Plugin(new FakeCreate { Failure = new InvalidOperationException("boom") }), csr: csr);
            await Enroll(Plugin(new FakeCreate()), csr: csr, type: EnrollmentType.Renew);
        });

        Assert.Contains(logs, l => l.Level == LogLevel.Trace);
        foreach (string line in bodyLines)
        {
            Assert.DoesNotContain(logs, l => l.Text.Contains(line));
        }
        Assert.DoesNotContain(logs, l => l.Text.Contains(bodyBase64));
        Assert.DoesNotContain(logs, l => l.Text.Contains("BEGIN CERTIFICATE REQUEST"));
        Assert.DoesNotContain(logs, l => l.Text.Contains(csrAsByteArray));
    }

    [Fact]
    public async Task TheBuildersTraceLines_WriteNoCsrSubjectSanOrExtensionValue_AndTheRequestIsTheSame()
    {
        // The request sent to Google is byte-identical with Trace on and off; the Trace lines carry only fingerprints.
        const string subject = "CN=subject-marker.example.test, O=OrgMarker";
        const string sanValue = "san-marker.example.test";
        const string extensionValue = "AQIDBAUGBwg=";
        string csr = NormalCsr.Value;
        var parameters = new Dictionary<string, string> { ["ExtensionData-1.2.3.4"] = extensionValue };
        var sans = new Dictionary<string, string[]> { ["Dns Name"] = new[] { sanValue } };

        CreateCertificateRequest Build() => new CreateCertificateRequestBuilder()
            .WithCsr(csr).WithSubject(subject).WithSans(sans).WithEnrollmentProductInfo(Product("tmpl1", parameters))
            .Build(M4Support.Location, M4Support.Project, M4Support.Pool, "ca1");

        CreateCertificateRequest quiet = Build();
        CreateCertificateRequest loud = null!;
        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(() =>
        {
            loud = Build();
            return Task.CompletedTask;
        });

        quiet.CertificateId = FixedId;
        loud.CertificateId = FixedId;
        Assert.Equal(quiet.ToByteArray(), loud.ToByteArray());
        Assert.Equal(Expected(csr, new Subject { CommonName = "subject-marker.example.test", Organization = "OrgMarker" }, SansOf(sanValue), "tmpl1",
            extensions: new[] { Extension(new[] { 1, 2, 3, 4 }, 1, 2, 3, 4, 5, 6, 7, 8) }, issuingCa: "ca1").ToByteArray(), loud.ToByteArray());

        Assert.Contains(logs, l => l.Level == LogLevel.Trace);
        foreach (string secret in new[] { subject, "subject-marker", "OrgMarker", sanValue, extensionValue, Lf(csr).Split('\n')[1], "BEGIN CERTIFICATE REQUEST" })
        {
            Assert.DoesNotContain(logs, l => l.Text.Contains(secret));
        }
        Assert.DoesNotContain(logs, l => l.Text.Contains(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(csr))));
    }

    private static SubjectAltNames SansOf(string dns)
    {
        var san = new SubjectAltNames();
        san.DnsNames.Add(dns);
        return san;
    }

    [Fact]
    public async Task RenewOrReissue_TheBaseClassLogsItsDecision_ItTreatsTheRequestAsRenew_WhichIsTheNewEnrollmentCode()
    {
        // The XML: the default decision renews when the plugin can renew. No override is needed to keep "same as new".
        var fake = new FakeCreate();

        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            await Enroll(Plugin(fake), type: EnrollmentType.RenewOrReissue);
        });

        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.Contains("The Gateway left renew or reissue to the plugin; treating the request as Renew."));
        Assert.Single(fake.Requests);
    }

    [Fact]
    public async Task TheBaseClassWritesTheFlow_AndTheOldFlowAndEntryExitLinesAreGone()
    {
        // Before: Trace flow "Enroll-<type>" with steps BuildRequest and Enroll, and Entered/Leaving 'Enroll'.
        // Now: Information "[enroll:<n>] begin" / "end (n ms)" from the base class.
        List<(LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            await Enroll(Plugin(new FakeCreate()), subject: "CN=flow-subject-marker");
        });

        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.Contains("[enroll:") && l.Text.Contains("begin"));
        Assert.Contains(logs, l => l.Level == LogLevel.Information && l.Text.Contains("[enroll:") && l.Text.Contains("end ("));
        Assert.DoesNotContain(logs, l => l.Text.Contains("Enroll-New"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("BuildRequest"));
        // The old flow step detail carried subject='...'. No line at Debug or above carries the subject now (Trace is checked
        // by the builder test; the client's own Trace "Request Json" line still carries the parsed subject, Proposed).
        Assert.DoesNotContain(logs, l => l.Level >= LogLevel.Debug && l.Text.Contains("flow-subject-marker"));
        // The client's own "Entered 'Enroll' method." Trace line is still written (the client is not part of this run's cleanup).
        Assert.Contains(logs, l => l.Level == LogLevel.Trace && l.Text.Contains("Entered 'Enroll' method."));
    }
}
