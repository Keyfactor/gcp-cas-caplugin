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
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Certificate = Google.Cloud.Security.PrivateCA.V1.Certificate;
using PublicKey = Google.Cloud.Security.PrivateCA.V1.PublicKey;
using GoogleRevocationReason = Google.Cloud.Security.PrivateCA.V1.RevocationReason;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests.Conformance;

/// <summary>
/// The conformance suite is only as good as its fake CA. These tests pin what <see cref="FakeGcpCas"/> does where the
/// baseline says how GCP behaves, so a change to the fake cannot make the suite pass for the wrong reason.
/// </summary>
public class FakeGcpCasTests
{
    private static readonly string Pool = new CaPoolName(FakeGcpCas.Project, FakeGcpCas.Location, FakeGcpCas.Pool).ToString();

    private static string NewCsr(string commonName)
    {
        using var rsa = RSA.Create(2048);
        return new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
    }

    private static CreateCertificateRequest CreateRequest(string id, string? csr = null, string? template = null)
    {
        var request = new CreateCertificateRequest
        {
            Parent = Pool,
            CertificateId = id,
            Certificate = new Certificate
            {
                Lifetime = Duration.FromTimeSpan(TimeSpan.FromDays(30)),
                Config = new CertificateConfig
                {
                    PublicKey = new PublicKey { Format = PublicKey.Types.KeyFormat.Pem, Key = ByteString.CopyFromUtf8(csr ?? NewCsr(id + ".example.test")) },
                },
            },
        };
        if (template != null)
        {
            request.Certificate.CertificateTemplate = template;
        }

        return request;
    }

    private static string NameOf(string id) => new CertificateName(FakeGcpCas.Project, FakeGcpCas.Location, FakeGcpCas.Pool, id).ToString();

    private static async Task<StatusCode> CodeOf(Func<Task> call) => (await Assert.ThrowsAsync<RpcException>(call)).StatusCode;

    private static async Task<List<string>> ListIds(FakeGcpCas fake, string? filter = null)
    {
        var request = new ListCertificatesRequest { Parent = Pool };
        if (filter != null)
        {
            request.Filter = filter;
        }

        var ids = new List<string>();
        await foreach (ListCertificatesResponse page in fake.ListCertificatesAsync(request).AsRawResponses())
        {
            ids.AddRange(page.Certificates.Select(c => CertificateName.Parse(c.Name).CertificateId));
        }

        return ids;
    }

    [Fact]
    public async Task Create_SignsTheCsrForReal_TheResultParses_AndIsReadableAgain()
    {
        var fake = new FakeGcpCas();

        Certificate created = await fake.CreateCertificateAsync(CreateRequest("c1", NewCsr("signed.example.test")));
        Certificate read = await fake.GetCertificateAsync(new GetCertificateRequest { Name = NameOf("c1") });

        using X509Certificate2 parsed = X509Certificate2.CreateFromPem(created.PemCertificate);
        Assert.Contains("signed.example.test", parsed.Subject);
        Assert.Equal(created.PemCertificate, read.PemCertificate);
        Assert.Equal(NameOf("c1"), read.Name);
        Assert.Null(read.RevocationDetails);   // GCP issues at once: a certificate, never a pending one
    }

    [Fact]
    public async Task Create_ARepeatedId_IsAlreadyExists_AndTextThatIsNotARequestIsInvalidArgument()
    {
        var fake = new FakeGcpCas();
        await fake.CreateCertificateAsync(CreateRequest("dup"));

        Assert.Equal(StatusCode.AlreadyExists, await CodeOf(() => fake.CreateCertificateAsync(CreateRequest("dup"))));
        Assert.Equal(StatusCode.InvalidArgument, await CodeOf(() => fake.CreateCertificateAsync(CreateRequest("bad", "this is not a request"))));
    }

    [Fact]
    public async Task Create_ATemplateIsCheckedAgainstItsOwnLocation()
    {
        var fake = new FakeGcpCas();
        string known = new CertificateTemplateName(FakeGcpCas.Project, FakeGcpCas.Location, "conformance-tls").ToString();
        string ofTheOtherLocation = new CertificateTemplateName(FakeGcpCas.Project, FakeGcpCas.Location, "template-of-the-other-location").ToString();

        Certificate created = await fake.CreateCertificateAsync(CreateRequest("t1", template: known));

        Assert.Equal(known, created.CertificateTemplate);
        Assert.Equal(StatusCode.NotFound, await CodeOf(() => fake.CreateCertificateAsync(CreateRequest("t2", template: ofTheOtherLocation))));
    }

    [Fact]
    public async Task Get_AnUnknownId_IsNotFound()
    {
        var fake = new FakeGcpCas();

        Assert.Equal(StatusCode.NotFound, await CodeOf(() => fake.GetCertificateAsync(new GetCertificateRequest { Name = NameOf("nobody") })));
    }

    [Fact]
    public async Task Revoke_RecordsTheState_ASecondRevokeIsFailedPrecondition_AnUnknownIdIsNotFound()
    {
        var fake = new FakeGcpCas();
        await fake.CreateCertificateAsync(CreateRequest("r1"));

        await fake.RevokeCertificateAsync(new RevokeCertificateRequest { Name = NameOf("r1"), Reason = GoogleRevocationReason.CessationOfOperation });
        Certificate read = await fake.GetCertificateAsync(new GetCertificateRequest { Name = NameOf("r1") });

        Assert.Equal(GoogleRevocationReason.CessationOfOperation, read.RevocationDetails.RevocationState);
        Assert.NotNull(read.RevocationDetails.RevocationTime);
        Assert.Equal(StatusCode.FailedPrecondition, await CodeOf(() => fake.RevokeCertificateAsync(new RevokeCertificateRequest { Name = NameOf("r1"), Reason = GoogleRevocationReason.KeyCompromise })));
        Assert.Equal(StatusCode.NotFound, await CodeOf(() => fake.RevokeCertificateAsync(new RevokeCertificateRequest { Name = NameOf("nobody"), Reason = GoogleRevocationReason.KeyCompromise })));
        // The first reason is the one GCP keeps.
        Assert.Equal(GoogleRevocationReason.CessationOfOperation, (await fake.GetCertificateAsync(new GetCertificateRequest { Name = NameOf("r1") })).RevocationDetails.RevocationState);
    }

    [Fact]
    public async Task List_IsPaged_InCreationOrder_AndShowsRevokedDetails()
    {
        var fake = new FakeGcpCas { ListPageSize = 2 };
        foreach (string id in new[] { "l1", "l2", "l3", "l4", "l5" })
        {
            await fake.CreateCertificateAsync(CreateRequest(id));
        }

        await fake.RevokeCertificateAsync(new RevokeCertificateRequest { Name = NameOf("l3"), Reason = GoogleRevocationReason.Superseded });

        var pages = new List<int>();
        var revoked = new List<string>();
        await foreach (ListCertificatesResponse page in fake.ListCertificatesAsync(new ListCertificatesRequest { Parent = Pool }).AsRawResponses())
        {
            pages.Add(page.Certificates.Count);
            revoked.AddRange(page.Certificates.Where(c => c.RevocationDetails != null).Select(c => CertificateName.Parse(c.Name).CertificateId));
        }

        Assert.Equal(new[] { 2, 2, 1 }, pages);
        Assert.Equal(new[] { "l1", "l2", "l3", "l4", "l5" }, await ListIds(fake));
        Assert.Equal(new[] { "l3" }, revoked);
    }

    [Fact]
    public async Task List_TheUpdateTimeFilter_SelectsByUpdateTime_AndAnEmptyListIsOnePage()
    {
        var fake = new FakeGcpCas();
        Assert.Empty(await ListIds(fake));

        await fake.CreateCertificateAsync(CreateRequest("old"));
        await Task.Delay(1100);
        DateTime between = DateTime.UtcNow;
        await Task.Delay(1100);
        await fake.CreateCertificateAsync(CreateRequest("new"));
        // A revocation is an update: the certificate is listed again by a filter that is later than its creation.
        await fake.RevokeCertificateAsync(new RevokeCertificateRequest { Name = NameOf("old"), Reason = GoogleRevocationReason.Superseded });

        // The filter string is the one the plugin writes (baseline 6.10 step 3): the Timestamp's own text, quotes included.
        string filter = $"update_time >= {Timestamp.FromDateTime(between)}";

        Assert.Equal(new[] { "old", "new" }, await ListIds(fake, filter));
        Assert.Equal(new[] { "old", "new" }, await ListIds(fake, "update_time >= \"2000-01-01T00:00:00Z\""));
        Assert.Empty(await ListIds(fake, "update_time >= \"2999-01-01T00:00:00Z\""));
        Assert.Equal(StatusCode.InvalidArgument, await CodeOf(() => ListIds(fake, "state = ENABLED")));
    }

    [Fact]
    public async Task Templates_AreListedPerLocation_OneToAPage()
    {
        var fake = new FakeGcpCas();

        var here = new List<string>();
        int pages = 0;
        await foreach (ListCertificateTemplatesResponse page in fake.ListCertificateTemplatesAsync(new ListCertificateTemplatesRequest { Parent = $"projects/{FakeGcpCas.Project}/locations/{FakeGcpCas.Location}" }).AsRawResponses())
        {
            pages++;
            here.AddRange(page.CertificateTemplates.Select(t => t.CertificateTemplateName.CertificateTemplateId));
        }

        var there = new List<string>();
        await foreach (ListCertificateTemplatesResponse page in fake.ListCertificateTemplatesAsync(new ListCertificateTemplatesRequest { Parent = $"projects/{FakeGcpCas.Project}/locations/{FakeGcpCas.OtherLocation}" }).AsRawResponses())
        {
            there.AddRange(page.CertificateTemplates.Select(t => t.CertificateTemplateName.CertificateTemplateId));
        }

        Assert.Equal(new[] { "conformance-tls", "conformance-client" }, here);
        Assert.Equal(2, pages);
        Assert.Equal(new[] { "template-of-the-other-location" }, there);
    }

    [Fact]
    public async Task PoolAndCa_AreEnterpriseAndEnabled_OtherNamesAreNotFound()
    {
        var fake = new FakeGcpCas();

        CaPool pool = await fake.GetCaPoolAsync(new GetCaPoolRequest { Name = Pool });
        CertificateAuthority ca = await fake.GetCertificateAuthorityAsync(new GetCertificateAuthorityRequest { Name = new CertificateAuthorityName(FakeGcpCas.Project, FakeGcpCas.Location, FakeGcpCas.Pool, FakeGcpCas.CaId).ToString() });

        Assert.Equal(CaPool.Types.Tier.Enterprise, pool.Tier);
        Assert.Equal(CertificateAuthority.Types.State.Enabled, ca.State);
        Assert.Equal(StatusCode.NotFound, await CodeOf(() => fake.GetCaPoolAsync(new GetCaPoolRequest { Name = new CaPoolName(FakeGcpCas.Project, FakeGcpCas.Location, "other").ToString() })));
        Assert.Equal(StatusCode.NotFound, await CodeOf(() => fake.GetCertificateAuthorityAsync(new GetCertificateAuthorityRequest { Name = new CertificateAuthorityName(FakeGcpCas.Project, FakeGcpCas.Location, FakeGcpCas.Pool, "other").ToString() })));
    }
}
