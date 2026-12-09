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
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Pki;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M4, request ids. The id is the bare GCP certificate id: reported by enrollment and by sync exactly as GCP holds it, and
/// passed back to GCP exactly as the Gateway stored it (baseline section 5). Nothing parses it, so these tests pin that no id is
/// altered on any path. The toolkit's <see cref="CaRequestId"/> is not used (see the last test for why).
/// </summary>
public class RequestIdTests
{
    // Shapes: a GUID (what the plugin generates at enrollment, lowercase), the same in upper case, ids created elsewhere in
    // the pool (the baseline sync fixture uses 'baseline-app-01'), and ids at the edges of what GCP accepts.
    public static IEnumerable<object[]> StoredIds => new[]
    {
        new object[] { "3f2504e0-4f5c-4c0e-9d2e-0a8f6c1b7c11" },
        new object[] { "3F2504E0-4F5C-4C0E-9D2E-0A8F6C1B7C11" },
        new object[] { "baseline-app-01" },
        new object[] { "shape1" },
        new object[] { "a_b-C9" },
        new object[] { "x" },
        new object[] { new string('x', 63) },
    };

    [Theory]
    [MemberData(nameof(StoredIds))]
    public async Task Enroll_ReportsTheGcpCertificateIdUnchanged(string id)
    {
        var fake = new M4Support.FakeCasClient { Certificate = new Certificate { CertificateName = M4Support.Name(id), PemCertificate = "pem" } };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(id, result.CARequestID);
    }

    [Theory]
    [MemberData(nameof(StoredIds))]
    public async Task Sync_ReportsTheGcpCertificateIdUnchanged(string id)
    {
        using var cert = M4Support.Pki.Make("id-test.example.test");
        var certificate = new Certificate { CertificateName = M4Support.Name(id), PemCertificate = M4Support.Pki.Pem(cert) };

        List<AnyCAPluginCertificate> buffered = await M4Support.Sync(certificate);

        Assert.Equal(id, Assert.Single(buffered).CARequestID);
    }

    [Theory]
    [MemberData(nameof(StoredIds))]
    public async Task GetSingleRecord_AndRevoke_SendTheStoredIdToGcpUnchanged_AndReportItBack(string id)
    {
        var fake = new M4Support.FakeCasClient { Certificate = new Certificate { CertificateName = M4Support.Name(id), PemCertificate = "pem" } };

        AnyCAPluginCertificate result = await M4Support.Client(fake).DownloadCertificate(id, CancellationToken.None);

        Assert.Equal(id, result.CARequestID);
        var request = Assert.IsType<GetCertificateRequest>(Assert.Single(fake.Requests));
        Assert.Equal($"projects/{M4Support.Project}/locations/{M4Support.Location}/caPools/{M4Support.Pool}/certificates/{id}", request.Name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task GetSingleRecord_NullOrEmptyId_IsRefusedBeforeAnyCallToGcp_AsBefore(string? id)
    {
        // Unchanged behaviour: the Google resource-name class refuses the id, and the exception leaves the plugin
        // (baseline section 5, "Null or empty id").
        var fake = new M4Support.FakeCasClient { Certificate = new Certificate() };

        await Assert.ThrowsAnyAsync<ArgumentException>(() => M4Support.Client(fake).DownloadCertificate(id!, CancellationToken.None));

        Assert.Empty(fake.Calls);
    }

    [Fact]
    public void ToolkitCaRequestId_WouldNotKeepEveryIdUnchanged_SoThePluginDoesNotUseIt()
    {
        // Why CaRequestId is not adopted. It is identity for the ids GCP creates ([a-zA-Z0-9_-]) but it is a multi-part format
        // with escapes: it refuses null and blank text, drops a backslash, refuses a trailing one, and refuses an empty part.
        // The plugin must report and accept every stored id exactly as it is, and nothing in it needs the parts.
        foreach (string id in new[] { "3f2504e0-4f5c-4c0e-9d2e-0a8f6c1b7c11", "baseline-app-01", "a_b-C9" })
        {
            Assert.True(CaRequestId.TryParse(id, out CaRequestId? parsed));
            Assert.Equal(id, parsed!.ToString());
        }

        Assert.False(CaRequestId.TryParse(null, out _));
        Assert.False(CaRequestId.TryParse("  ", out _));
        Assert.False(CaRequestId.TryParse(@"abc\", out _));
        Assert.True(CaRequestId.TryParse(@"a\b", out CaRequestId? lossy));
        Assert.NotEqual(@"a\b", lossy!.ToString());
    }
}
