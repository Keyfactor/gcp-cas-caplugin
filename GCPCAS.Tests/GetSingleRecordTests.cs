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
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.GCPCAS;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 2: get single record runs in the toolkit base class's <c>GetRecordAsync</c> hook. Every test calls the
/// plugin the way the Gateway does, through <see cref="IAnyCAPlugin"/>, with the real client over a fake gRPC client.
/// What the Gateway receives for each outcome is asserted here; where it differs from before, the baseline (section 14,
/// 2026-12-03) lists the difference as Proposed.
/// </summary>
public class GetSingleRecordTests
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-9876543210";
    private const string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>Fake gRPC client: one certificate or one failure for <c>GetCertificate</c>; records requests and tokens.</summary>
    private sealed class FakeGet : CertificateAuthorityServiceClient
    {
        public Certificate? Certificate { get; set; }
        public Exception? Failure { get; set; }
        public List<GetCertificateRequest> Requests { get; } = new();
        public List<CancellationToken> Tokens { get; } = new();

        public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
        {
            Requests.Add(request);
            Tokens.Add(callSettings?.CancellationToken ?? CancellationToken.None);
            return Failure != null ? Task.FromException<Certificate>(Failure) : Task.FromResult(Certificate!);
        }
    }

    private static IAnyCAPlugin Plugin(FakeGet fake, bool enabled = true, string? key = null)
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

    private static Certificate Issued(string id, string pem, string? template = null)
    {
        var certificate = new Certificate { CertificateName = M4Support.Name(id), PemCertificate = pem };
        if (template != null)
        {
            certificate.CertificateTemplate = new CertificateTemplateName(M4Support.Project, M4Support.Location, template).ToString();
        }
        return certificate;
    }

    private static Certificate.Types.RevocationDetails Revoked(RevocationReason reason, DateTime whenUtc) => new()
    {
        RevocationState = reason,
        RevocationTime = Timestamp.FromDateTime(whenUtc),
    };

    // ---- found ----------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Found_GatewayReceivesStatus40_TheIdBare_ProductDefault_AndNoRevocation()
    {
        using var cert = M4Support.Pki.Make("found.example.test");
        var fake = new FakeGet { Certificate = Issued("abc-1", M4Support.Pki.Pem(cert)) };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("abc-1");

        Assert.Equal("abc-1", result.CARequestID);
        Assert.Equal(40, result.Status);
        Assert.Equal("Default", result.ProductID);
        Assert.Null(result.RevocationDate);
        Assert.Null(result.RevocationReason);
    }

    [Fact]
    public async Task Found_WithATemplate_GatewayReceivesTheTemplateIdAsTheProduct()
    {
        using var cert = M4Support.Pki.Make("tmpl.example.test");
        var fake = new FakeGet { Certificate = Issued("abc-2", M4Support.Pki.Pem(cert), "my-template") };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("abc-2");

        Assert.Equal("my-template", result.ProductID);
    }

    [Theory]
    [InlineData("pem-with-lf-and-final-newline")]
    [InlineData("pem-with-crlf-no-final-newline")]
    [InlineData("pem-with-text-before")]
    [InlineData("chain-leaf-then-issuer")]
    public async Task Found_GatewayReceivesTheCertificateTextExactlyAsGcpSentIt_PemWithHeaders_Q22(string shape)
    {
        // The toolkit's own conversion would hand the Gateway base64 DER without headers (probed in run 2). The owner
        // decided (Q22) that the Gateway keeps getting what GCP sent, byte for byte.
        using var issuer = M4Support.Pki.Make("issuer.example.test", isCa: true);
        using var cert = M4Support.Pki.Make("text.example.test", issuer);
        string pem = M4Support.Pki.Pem(cert);
        string sent = shape switch
        {
            "pem-with-lf-and-final-newline" => pem,
            "pem-with-crlf-no-final-newline" => pem.TrimEnd().Replace("\n", "\r\n"),
            "pem-with-text-before" => "Subject: something\n" + pem,
            _ => pem + M4Support.Pki.Pem(issuer),
        };
        var fake = new FakeGet { Certificate = Issued("t1", sent) };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("t1");

        Assert.Equal(sent, result.Certificate);
    }

    [Theory]
    [InlineData("this is not a certificate")]
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")]
    public async Task Found_CertificateTextThatIsNotACertificate_NowFailsWithACaPluginException_Proposed(string sent)
    {
        // Before: whatever GCP sent was handed over untouched (the sync guard is the only place that judged it, and it is
        // not involved here). Now the base class reads the text as a certificate before the Gateway gets the record.
        // GCP sends a certificate, so none is expected in practice (UNVERIFIED).
        var fake = new FakeGet { Certificate = Issued("t2", sent) };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord("t2"));

        Assert.IsAssignableFrom<CaPluginException>(failure);
    }

    [Fact]
    public async Task Found_TheCertificateTextIsPemWithHeaders()
    {
        using var cert = M4Support.Pki.Make("headers.example.test");
        var fake = new FakeGet { Certificate = Issued("h1", M4Support.Pki.Pem(cert)) };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("h1");

        Assert.StartsWith("-----BEGIN CERTIFICATE-----", result.Certificate);
        Assert.Contains("-----END CERTIFICATE-----", result.Certificate);
    }

    [Fact]
    public async Task Found_EmptyCertificateText_IsPassedOnAsItWas()
    {
        var fake = new FakeGet { Certificate = Issued("e1", "") };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("e1");

        Assert.Equal("", result.Certificate);
        Assert.Equal(40, result.Status);
    }

    // ---- found, revoked ---------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(RevocationReason.Unspecified, 0)]
    [InlineData(RevocationReason.KeyCompromise, 1)]
    [InlineData(RevocationReason.CessationOfOperation, 5)]
    [InlineData(RevocationReason.PrivilegeWithdrawn, 7)]
    [InlineData(RevocationReason.AttributeAuthorityCompromise, 8)]
    public async Task FoundRevoked_GatewayReceivesStatus50_TheRevocationTime_AndGcpsOwnReasonNumber(RevocationReason reason, int expectedNumber)
    {
        using var cert = M4Support.Pki.Make("revoked.example.test");
        DateTime when = new DateTime(2026, 5, 6, 7, 8, 9, DateTimeKind.Utc);
        Certificate certificate = Issued("r1", M4Support.Pki.Pem(cert));
        certificate.RevocationDetails = Revoked(reason, when);
        var fake = new FakeGet { Certificate = certificate };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord("r1");

        Assert.Equal(50, result.Status);
        Assert.Equal(expectedNumber, result.RevocationReason);   // raw GCP number, not mapped to RFC 5280 (baseline section 8)
        Assert.Equal(when, result.RevocationDate);
        Assert.Equal(DateTimeKind.Utc, result.RevocationDate!.Value.Kind);
        Assert.Equal(M4Support.Pki.Pem(cert), result.Certificate);
        Assert.Equal("r1", result.CARequestID);
    }

    [Fact]
    public async Task FoundRevoked_RevocationDetailsWithoutATime_StillFailsWithNullReference_D33_AsBefore()
    {
        Certificate certificate = Issued("r2", "pem");
        certificate.RevocationDetails = new Certificate.Types.RevocationDetails { RevocationState = RevocationReason.KeyCompromise };
        var fake = new FakeGet { Certificate = certificate };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord("r2"));

        Assert.IsType<NullReferenceException>(failure);
    }

    // ---- null or empty id -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task NullId_GatewayReceivesTheGoogleArgumentNullException_AsBefore_AndNoCallIsMade()
    {
        var fake = new FakeGet { Certificate = new Certificate() };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord(null!));

        Assert.IsType<ArgumentNullException>(failure);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task EmptyId_GatewayReceivesTheGoogleArgumentException_AsBefore_AndNoCallIsMade()
    {
        var fake = new FakeGet { Certificate = new Certificate() };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord(""));

        Assert.Equal(typeof(ArgumentException), failure!.GetType());
        Assert.Empty(fake.Requests);
    }

    // ---- not found and other GCP failures -----------------------------------------------------------------------------------

    [Fact]
    public async Task NotFound_GatewayReceivesTheSameRpcExceptionObject_NotNull_NotABusinessError()
    {
        var notFound = new RpcException(new Status(StatusCode.NotFound, "certificate abc-404 not found"));
        var fake = new FakeGet { Failure = notFound };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord("abc-404"));

        Assert.Same(notFound, failure);
        Assert.Equal(StatusCode.NotFound, ((RpcException)failure!).StatusCode);
    }

    [Theory]
    [InlineData(StatusCode.PermissionDenied)]
    [InlineData(StatusCode.Unauthenticated)]
    [InlineData(StatusCode.Unavailable)]
    [InlineData(StatusCode.InvalidArgument)]
    public async Task OtherRpcException_GatewayReceivesTheSameObject(StatusCode code)
    {
        var rpc = new RpcException(new Status(code, "detail text"));
        var fake = new FakeGet { Failure = rpc };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord("abc-9"));

        Assert.Same(rpc, failure);
    }

    // ---- disabled, not configured -----------------------------------------------------------------------------------------

    [Fact]
    public async Task Disabled_GatewayReceivesACaBusinessException_NoCallIsMade_Proposed()
    {
        // Before: NullReferenceException (no client was built for a disabled CA, S3). Now the base class refuses.
        var fake = new FakeGet { Certificate = new Certificate() };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake, enabled: false).GetSingleRecord("abc-1"));

        Assert.IsType<CaBusinessException>(failure);
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", failure!.Message);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task BeforeInitialize_GatewayReceivesACaConfigurationException_Proposed()
    {
        // Before: NullReferenceException (no client). Same rule as Ping before Initialize (Decided in run 1).
        IAnyCAPlugin plugin = new GCPCASCAPlugin();

        Exception? failure = await Record.ExceptionAsync(() => plugin.GetSingleRecord("abc-1"));

        Assert.IsType<CaConfigurationException>(failure);
        Assert.Equal("The plugin has not been configured.", failure!.Message);
    }

    // ---- cancellation -----------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Cancelled_TheGatewayGivesNoToken_SoTheCallIsNeverCancelledFromTheInterface()
    {
        // IAnyCAPlugin.GetSingleRecord has no token, so a cancelled call cannot be driven through the interface (as before).
        // What can be shown: the token the Google call receives is one that cannot be cancelled.
        using var cert = M4Support.Pki.Make("token.example.test");
        var fake = new FakeGet { Certificate = Issued("c1", M4Support.Pki.Pem(cert)) };

        await Plugin(fake).GetSingleRecord("c1");

        Assert.False(Assert.Single(fake.Tokens).CanBeCanceled);
    }

    [Fact]
    public async Task Cancelled_IfGoogleReportsCancellation_GatewayReceivesTheOperationCanceledException()
    {
        var cancelled = new OperationCanceledException("cancelled by the host");
        var fake = new FakeGet { Failure = cancelled };

        Exception? failure = await Record.ExceptionAsync(() => Plugin(fake).GetSingleRecord("c2"));

        Assert.Same(cancelled, failure);
    }

    // ---- the id goes to GCP unchanged ------------------------------------------------------------------------------------

    [Theory]
    [InlineData("3f2504e0-4f5c-4c0e-9d2e-0a8f6c1b7c11")]
    [InlineData("3F2504E0-4F5C-4C0E-9D2E-0A8F6C1B7C11")]
    [InlineData("baseline-app-01")]
    [InlineData("a_b-C9")]
    [InlineData("x")]
    public async Task TheStoredIdIsSentToGcpUnchanged_AndReportedBackUnchanged(string id)
    {
        using var cert = M4Support.Pki.Make("id.example.test");
        var fake = new FakeGet { Certificate = Issued(id, M4Support.Pki.Pem(cert)) };

        AnyCAPluginCertificate result = await Plugin(fake).GetSingleRecord(id);

        GetCertificateRequest request = Assert.Single(fake.Requests);
        Assert.Equal($"projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}/certificates/{id}", request.Name);
        Assert.Equal(id, result.CARequestID);
    }

    [Fact]
    public async Task OneCallToGcp_PerLookup()
    {
        using var cert = M4Support.Pki.Make("once.example.test");
        var fake = new FakeGet { Certificate = Issued("o1", M4Support.Pki.Pem(cert)) };

        await Plugin(fake).GetSingleRecord("o1");

        Assert.Single(fake.Requests);
    }

    // ---- the secret --------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAnyMessage_OrAnyLogLine_ForFoundNotFoundAndDisabled()
    {
        var messages = new List<string>();
        List<(Microsoft.Extensions.Logging.LogLevel Level, string Text)> logs = await M4Support.CaptureLogs(async () =>
        {
            using var cert = M4Support.Pki.Make("secret.example.test");

            AnyCAPluginCertificate found = await Plugin(new FakeGet { Certificate = Issued("s1", M4Support.Pki.Pem(cert)) }, key: FakeKeyJson).GetSingleRecord("s1");
            messages.Add(found.CARequestID + found.Certificate + found.ProductID);

            Exception? notFound = await Record.ExceptionAsync(() => Plugin(new FakeGet { Failure = new RpcException(new Status(StatusCode.NotFound, "no such certificate")) }, key: FakeKeyJson).GetSingleRecord("s2"));
            messages.Add(notFound!.ToString());

            Exception? disabled = await Record.ExceptionAsync(() => Plugin(new FakeGet(), enabled: false, key: FakeKeyJson).GetSingleRecord("s3"));
            messages.Add(disabled!.ToString());
        });

        Assert.NotEmpty(logs);
        Assert.DoesNotContain(messages, m => m.Contains(KeyMarker));
        Assert.DoesNotContain(logs, l => l.Text.Contains(KeyMarker));
    }

    // ---- what the base class logs ------------------------------------------------------------------------------------------

    [Fact]
    public async Task TheBaseClassWritesTheFlow_AndTheIdIsNoLongerInTheFlowName_OnlyInTheClientsDebugLine()
    {
        // Before: Trace flow "GetSingleRecord({id})" with one step "DownloadCertificate" (detail caRequestID=...).
        // Now: Information "[get-record:<n>] begin" / "end (n ms)", a Debug step "fetch", and on failure an Error line
        // "failed in step 'fetch'" with the exception's text. The id appears only in the client's own Debug line.
        using var cert = M4Support.Pki.Make("flow.example.test");

        var logs = await M4Support.CaptureLogs(async () =>
        {
            await Plugin(new FakeGet { Certificate = Issued("f1-id", M4Support.Pki.Pem(cert)) }).GetSingleRecord("f1-id");
            await Record.ExceptionAsync(() => Plugin(new FakeGet { Failure = new RpcException(new Status(StatusCode.NotFound, "gone")) }).GetSingleRecord("f2-id"));
        });

        Assert.Contains(logs, l => l.Level == Microsoft.Extensions.Logging.LogLevel.Information && l.Text.Contains("[get-record:") && l.Text.Contains("begin"));
        Assert.Contains(logs, l => l.Level == Microsoft.Extensions.Logging.LogLevel.Information && l.Text.Contains("[get-record:") && l.Text.Contains("end ("));
        Assert.Contains(logs, l => l.Level == Microsoft.Extensions.Logging.LogLevel.Error && l.Text.Contains("failed in step 'fetch'") && l.Text.Contains("gone"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("GetSingleRecord(f1-id)"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("Entered 'GetSingleRecord'"));
        Assert.DoesNotContain(logs, l => l.Text.Contains("[get-record:") && l.Text.Contains("f1-id"));
        Assert.Contains(logs, l => l.Level == Microsoft.Extensions.Logging.LogLevel.Debug && l.Text.Contains("Downloading certificate with ID f1-id"));
    }
}
