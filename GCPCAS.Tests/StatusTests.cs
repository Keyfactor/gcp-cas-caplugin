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

using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M4, statuses. GCP returns no status word: the plugin derives GENERATED (40) or REVOKED (50) from
/// <c>RevocationDetails</c> and uses FAILED (11) and CANCELLED (100) for enrollment failures. These tests pin the numbers the
/// Gateway has always been given (baseline section 7) through the real client code paths, and the small status class that now
/// holds the decision.
/// </summary>
public class StatusTests
{
    private static Certificate Issued(string id) => new()
    {
        CertificateName = M4Support.Name(id),
        PemCertificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    };

    // ---- derived from RevocationDetails (get single record and sync share one conversion) ----------------------------

    [Fact]
    public async Task NotRevoked_IsGenerated_40_WithNoRevocationDate_OrReason()
    {
        var fake = new M4Support.FakeCasClient { Certificate = Issued("c1") };

        AnyCAPluginCertificate result = await M4Support.Client(fake).DownloadCertificate("c1", CancellationToken.None);

        Assert.Equal(40, result.Status);
        Assert.Null(result.RevocationDate);
        Assert.Null(result.RevocationReason);
    }

    [Fact]
    public async Task Revoked_WithDetails_IsRevoked_50_WithTheDateAndTheRawGcpReasonNumber()
    {
        Certificate certificate = Issued("c2");
        certificate.RevocationDetails = new Certificate.Types.RevocationDetails
        {
            RevocationState = RevocationReason.CessationOfOperation,
            RevocationTime = Timestamp.FromDateTime(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc)),
        };
        var fake = new M4Support.FakeCasClient { Certificate = certificate };

        AnyCAPluginCertificate result = await M4Support.Client(fake).DownloadCertificate("c2", CancellationToken.None);

        Assert.Equal(50, result.Status);
        Assert.Equal(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), result.RevocationDate);
        Assert.Equal(5, result.RevocationReason); // (int)GCP RevocationReason, not remapped (baseline section 8)
    }

    [Fact]
    public async Task Revoked_WithDetailsPresentButEmpty_IsDecidedByThePresenceOfTheDetails_NotTheirContent()
    {
        // RevocationDetails is a message field: present but with no time and no state still means "revoked" to the old code
        // ("revoked if and only if RevocationDetails is not null"). Its date read throws today because the time is null;
        // that is an existing defect, recorded in the baseline, and this test only pins that the status decision is by presence.
        Certificate certificate = Issued("c3");
        certificate.RevocationDetails = new Certificate.Types.RevocationDetails();
        var fake = new M4Support.FakeCasClient { Certificate = certificate };

        Exception? failure = await Record.ExceptionAsync(() => M4Support.Client(fake).DownloadCertificate("c3", CancellationToken.None));

        // Old code and new code behave the same: the null time is dereferenced after the status is chosen.
        Assert.IsType<NullReferenceException>(failure);
    }

    [Fact]
    public async Task Sync_ReportsRevokedAndGenerated_WithTheSameNumbersAsGetSingleRecord()
    {
        Certificate revoked = Issued("revoked-1");
        revoked.RevocationDetails = new Certificate.Types.RevocationDetails
        {
            RevocationState = RevocationReason.KeyCompromise,
            RevocationTime = Timestamp.FromDateTime(DateTime.UtcNow.AddDays(-1)),
        };
        Certificate active = Issued("active-1");

        // the 'AAAA' PEM does not parse, so the sync guard would skip it: use real certificates here
        using var a = M4Support.Pki.Make("a.example.test");
        using var b = M4Support.Pki.Make("b.example.test");
        revoked.PemCertificate = M4Support.Pki.Pem(a);
        active.PemCertificate = M4Support.Pki.Pem(b);

        List<AnyCAPluginCertificate> buffered = await M4Support.Sync(revoked, active);

        Assert.Equal(new[] { "revoked-1", "active-1" }, buffered.Select(c => c.CARequestID));
        Assert.Equal(new[] { 50, 40 }, buffered.Select(c => c.Status));
        Assert.Equal(1, buffered[0].RevocationReason);
        Assert.Null(buffered[1].RevocationReason);
    }

    // ---- enrollment outcomes ----------------------------------------------------------------------------------------

    [Fact]
    public async Task Enroll_Issued_IsGenerated_40()
    {
        var fake = new M4Support.FakeCasClient { Certificate = Issued("new-1") };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(40, result.Status);
    }

    [Fact]
    public async Task Enroll_RpcException_IsFailed_11()
    {
        var fake = new M4Support.FakeCasClient { CreateFailure = new RpcException(new Status(StatusCode.PermissionDenied, "denied")) };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(11, result.Status);
        Assert.Equal("RPC Error: denied", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_OtherException_IsFailed_11()
    {
        var fake = new M4Support.FakeCasClient { CreateFailure = new InvalidOperationException("boom") };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(11, result.Status);
        Assert.Equal("Unexpected error: boom", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_Cancelled_IsCancelled_100()
    {
        var fake = new M4Support.FakeCasClient { CreateFailure = new OperationCanceledException() };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(100, result.Status);
        Assert.Equal("Certificate enrollment was canceled.", result.StatusMessage);
    }

    [Fact]
    public async Task Plugin_Revoke_Returns_Revoked_50()
    {
        var plugin = new Keyfactor.Extensions.CAPlugin.GCPCAS.GCPCASCAPlugin(new RevokeOnlyClient());
        // Since M5 run 3 revoke is the base class's, which refuses operations before Initialize (Decided 2026-12-03,
        // runs 1 and 2): configure first. Setup only; no expectation changed.
        plugin.Initialize(new ConfiguredProvider(), null!);

        int status = await plugin.Revoke("any-id", "00", 5);

        Assert.Equal(50, status);
    }

    // ---- the status class itself ------------------------------------------------------------------------------------

    [Theory]
    [InlineData(CertStatus.Issued, 40)]
    [InlineData(CertStatus.Revoked, 50)]
    [InlineData(CertStatus.Failed, 11)]
    public void ToGateway_GivesTheNumbersThePluginHasAlwaysReported(CertStatus state, int expected)
    {
        Assert.Equal(expected, (int)GcpCertificateStatus.ToGateway(state));
    }

    [Fact]
    public void Cancelled_Is_100()
    {
        // CertStatus has no cancelled member, so the plugin keeps its own constant (GatewayStatusCode from M5).
        Assert.Equal(100, (int)GcpCertificateStatus.Cancelled);
    }

    [Theory]
    [InlineData(CertStatus.Unknown)]
    [InlineData(CertStatus.Pending)]
    public void ToGateway_RefusesStatesThePluginCanNeverProduce(CertStatus state)
    {
        // GCP returns no status word and never answers "pending": there is no unknown word to map. A state with no
        // Gateway number throws instead of being given a guessed one.
        Assert.Throws<ArgumentOutOfRangeException>(() => GcpCertificateStatus.ToGateway(state));
    }

    [Fact]
    public void FromRevocationDetails_IsRevokedExactlyWhenThereAreDetails()
    {
        Assert.Equal(CertStatus.Issued, GcpCertificateStatus.FromRevocationDetails(null!));
        Assert.Equal(CertStatus.Revoked, GcpCertificateStatus.FromRevocationDetails(new Certificate.Types.RevocationDetails()));
    }

    private sealed class ConfiguredProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new()
        {
            ["LocationId"] = M4Support.Location, ["ProjectId"] = M4Support.Project, ["CAPool"] = M4Support.Pool,
        };
    }

    private sealed class RevokeOnlyClient : IGCPCASClient
    {
        public Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken) => Task.CompletedTask;
        public Task ValidateConnection(CancellationToken cancelToken) => throw new NotSupportedException();
        public Task<List<string>> GetTemplates(CancellationToken cancelToken) => throw new NotSupportedException();
        public Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task<int> DownloadAllIssuedCertificates(System.Collections.Concurrent.BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null) => throw new NotSupportedException();
        public Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task Enable() => Task.CompletedTask;
        public Task Disable() => Task.CompletedTask;
        public bool IsEnabled() => true;
    }
}
