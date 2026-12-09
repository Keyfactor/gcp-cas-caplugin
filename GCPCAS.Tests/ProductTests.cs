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
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Microsoft.Extensions.Logging;
using Certificate = Google.Cloud.Security.PrivateCA.V1.Certificate;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M5, run 7: the product list, product validation and the annotations. Every test calls the plugin the way the
/// Gateway does, through <see cref="IAnyCAPlugin"/>, with the real client over a fake gRPC client. Where the Gateway now
/// receives something different from before, the baseline (section 14, 2026-12-04) lists it as Proposed.
/// </summary>
public class ProductTests
{
    private const string KeyMarker = "SENTINEL-SERVICE-ACCOUNT-KEY-5544332211";

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    /// <summary>Fake gRPC client: templates in pages, a failure for the template call, and a canned create.</summary>
    private sealed class FakeCa : CertificateAuthorityServiceClient
    {
        public List<string[]> Pages { get; set; } = new();
        public Exception? ListFailure { get; set; }
        public int ListCalls { get; private set; }
        public List<ListCertificateTemplatesRequest> ListRequests { get; } = new();
        public List<CreateCertificateRequest> Creates { get; } = new();
        public int RawPagesRead { get; private set; }

        public override PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate> ListCertificateTemplatesAsync(ListCertificateTemplatesRequest request, CallSettings callSettings = null!)
        {
            ListCalls++;
            ListRequests.Add(request);
            if (ListFailure != null)
            {
                throw ListFailure;
            }
            var pages = new List<ListCertificateTemplatesResponse>();
            int number = 0;
            foreach (string[] ids in Pages.ToArray())
            {
                var page = new ListCertificateTemplatesResponse { NextPageToken = ++number < Pages.Count ? "token-" + number : "" };
                foreach (string id in ids)
                {
                    page.CertificateTemplates.Add(new CertificateTemplate { CertificateTemplateName = new CertificateTemplateName(M4Support.Project, M4Support.Location, id) });
                }
                pages.Add(page);
            }
            return new FakePaged(pages, () => RawPagesRead++);
        }

        public override Task<Certificate> CreateCertificateAsync(CreateCertificateRequest request, CallSettings callSettings = null!)
        {
            Creates.Add(request);
            return Task.FromResult(new Certificate { CertificateName = M4Support.Name("abc-1"), PemCertificate = LeafPem.Value });
        }
    }

    private sealed class FakePaged : PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate>
    {
        private readonly IReadOnlyList<ListCertificateTemplatesResponse> _pages;
        private readonly Action _onPage;
        public FakePaged(IReadOnlyList<ListCertificateTemplatesResponse> pages, Action onPage) { _pages = pages; _onPage = onPage; }

        public override async IAsyncEnumerable<ListCertificateTemplatesResponse> AsRawResponses()
        {
            foreach (ListCertificateTemplatesResponse page in _pages)
            {
                await Task.Yield();
                _onPage();
                yield return page;
            }
        }

        public override async IAsyncEnumerator<CertificateTemplate> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            foreach (ListCertificateTemplatesResponse page in _pages)
            {
                foreach (CertificateTemplate template in page.CertificateTemplates)
                {
                    await Task.Yield();
                    yield return template;
                }
            }
        }
    }

    /// <summary>The plugin with a cache time the tests can set (the property is protected).</summary>
    private sealed class TimedPlugin : GCPCASCAPlugin
    {
        public TimeSpan? CacheTime { get; set; }
        public TimeSpan DefaultCacheTime => base.ProductIdsCacheTime;
        protected override TimeSpan ProductIdsCacheTime => CacheTime ?? base.ProductIdsCacheTime;
    }

    private static readonly Lazy<string> LeafPem = new(() =>
    {
        using X509Certificate2 leaf = M4Support.Pki.Make("leaf.example.test");
        return M4Support.Pki.Pem(leaf);
    });

    private static readonly Lazy<string> NormalCsr = new(() =>
    {
        using var rsa = RSA.Create(2048);
        return new CertificateRequest("CN=normal.example.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
    });

    private sealed class Made
    {
        public IAnyCAPlugin Gateway = null!;
        public TimedPlugin Plugin = null!;
        public int ClientsBuilt;
    }

    private static Made Make(FakeCa fake, bool enabled = true, bool initialize = true, TimeSpan? cacheTime = null, string? key = null)
    {
        var made = new Made();
        made.Plugin = new TimedPlugin
        {
            CacheTime = cacheTime,
            ClientFactory = _ =>
            {
                made.ClientsBuilt++;
                return new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, "");
            },
        };
        made.Gateway = made.Plugin;
        if (initialize)
        {
            var data = new Dictionary<string, object>
            {
                ["LocationId"] = M4Support.Location,
                ["ProjectId"] = M4Support.Project,
                ["CAPool"] = M4Support.Pool,
                ["Enabled"] = enabled,
            };
            if (key != null) data["ServiceAccountKey"] = key;
            made.Gateway.Initialize(new Provider(data), null!);
        }
        return made;
    }

    private static string[] Ids(int from, int count) => Enumerable.Range(from, count).Select(i => "tpl-" + i).ToArray();

    private static Task<EnrollmentResult> Enroll(IAnyCAPlugin gateway, string productId, EnrollmentType type = EnrollmentType.New, Dictionary<string, string>? parameters = null)
        => gateway.Enroll(NormalCsr.Value, "CN=normal.example.test", new Dictionary<string, string[]>(), new EnrollmentProductInfo { ProductID = productId, ProductParameters = parameters ?? new Dictionary<string, string>() }, RequestFormat.PKCS10, type);

    private static EnrollmentProductInfo Product(string? id, Dictionary<string, string>? parameters) => new() { ProductID = id!, ProductParameters = parameters! };

    private static List<string> Texts(List<(LogLevel Level, string Text)> lines, LogLevel atLeast = LogLevel.Trace)
        => lines.Where(l => l.Level >= atLeast).Select(l => l.Text).ToList();

    // ---- the product list: what the Gateway receives ---------------------------------------------------------------------

    [Fact]
    public void ProductList_IsTheClientsTemplatesInApiOrder_WithDefaultLast()
    {
        var fake = new FakeCa { Pages = { new[] { "zz", "aa", "Mm", "a1" } } };

        List<string> ids = Make(fake).Gateway.GetProductIds();

        Assert.Equal(new[] { "zz", "aa", "Mm", "a1", "Default" }, ids);   // not sorted: the API's order
    }

    [Fact]
    public void ProductList_EveryPageIsRead_InOrder()
    {
        var fake = new FakeCa { Pages = { new[] { "p1a", "p1b" }, new[] { "p2a" }, new string[0], new[] { "p4a", "p4b", "p4c" } } };

        List<string> ids = Make(fake).Gateway.GetProductIds();

        Assert.Equal(new[] { "p1a", "p1b", "p2a", "p4a", "p4b", "p4c", "Default" }, ids);
        Assert.Equal(4, fake.RawPagesRead);
        Assert.Equal(1, fake.ListCalls);
    }

    [Fact]
    public void ProductList_TenPagesOfAHundred_AllThousandInOrder_ThenDefault()
    {
        var fake = new FakeCa { Pages = Enumerable.Range(0, 10).Select(i => Ids(i * 100, 100)).ToList() };

        List<string> ids = Make(fake).Gateway.GetProductIds();

        Assert.Equal(1001, ids.Count);
        Assert.Equal(Enumerable.Range(0, 1000).Select(i => "tpl-" + i).Append("Default"), ids);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void ProductList_NoTemplatesAtTheLocation_IsOnlyDefault(int emptyPages)
    {
        var fake = new FakeCa { Pages = Enumerable.Range(0, emptyPages).Select(_ => new string[0]).ToList() };

        Assert.Equal(new[] { "Default" }, Make(fake).Gateway.GetProductIds());
    }

    [Fact]
    public void ProductList_ATemplateNamedDefault_IsListedTwice_AsBefore_D17()
    {
        var fake = new FakeCa { Pages = { new[] { "Default", "z" } } };

        Assert.Equal(new[] { "Default", "z", "Default" }, Make(fake).Gateway.GetProductIds());
    }

    [Fact]
    public async Task ProductList_IsExactlyWhatTheClientListsForTheSameAnswers()
    {
        var fake = new FakeCa { Pages = { new[] { "b", "a" }, new[] { "c" } } };
        List<string> fromClient = await M4Support.Client(fake).GetTemplates(CancellationToken.None);

        List<string> fromGateway = Make(fake).Gateway.GetProductIds();

        Assert.Equal(fromClient, fromGateway);
    }

    [Fact]
    public void ProductList_TheRequestIsPerProjectAndLocation_NotPerPoolOrCa()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        Make(fake).Gateway.GetProductIds();

        ListCertificateTemplatesRequest request = Assert.Single(fake.ListRequests);
        Assert.Equal($"projects/{M4Support.Project}/locations/{M4Support.Location}", request.Parent);
        Assert.Equal("", request.PageToken);
        Assert.Equal(0, request.PageSize);
    }

    [Fact]
    public void ProductList_TheProductIdsProperty_IsEmpty_TheListComesFromTheCa()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        var plugin = Make(fake).Plugin;

        Assert.Empty(plugin.ProductIds);
    }

    // ---- the cache -----------------------------------------------------------------------------------------------------------

    [Fact]
    public void Cache_TheDefaultTimeIsFiveMinutes()
    {
        Assert.Equal(TimeSpan.FromMinutes(5), new TimedPlugin().DefaultCacheTime);
    }

    [Fact]
    public void Cache_TheListIsReadOnce_ForRepeatedCalls()
    {
        var fake = new FakeCa { Pages = { new[] { "a", "b" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;

        Assert.Equal(new[] { "a", "b", "Default" }, gateway.GetProductIds());
        fake.Pages = new List<string[]> { new[] { "changed" } };   // the CA changes; the cached list is still used
        Assert.Equal(new[] { "a", "b", "Default" }, gateway.GetProductIds());
        Assert.Equal(1, fake.ListCalls);
    }

    [Fact]
    public async Task Cache_ZeroReadsOnEveryUse()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake, cacheTime: TimeSpan.Zero).Gateway;

        gateway.GetProductIds();
        gateway.GetProductIds();
        await Enroll(gateway, "a");

        Assert.Equal(3, fake.ListCalls);
    }

    [Fact]
    public void Cache_IsDroppedWhenThePluginIsInitializedAgain()
    {
        var fake = new FakeCa { Pages = { new[] { "old" } } };
        var made = Make(fake);
        Assert.Equal(new[] { "old", "Default" }, made.Gateway.GetProductIds());
        fake.Pages = new List<string[]> { new[] { "new" } };

        made.Gateway.Initialize(new Provider(new Dictionary<string, object>
        {
            ["LocationId"] = M4Support.Location, ["ProjectId"] = M4Support.Project, ["CAPool"] = M4Support.Pool,
        }), null!);

        Assert.Equal(new[] { "new", "Default" }, made.Gateway.GetProductIds());
        Assert.Equal(2, fake.ListCalls);
    }

    [Fact]
    public async Task Cache_ATemplateCreatedAfterTheListWasRead_IsFoundByOneRereadOnTheUnknownId()
    {
        // Found by running (the XML does not describe it): an unknown product id makes the base class read the list once
        // more before it refuses, so a template created inside the cache time is not refused.
        var fake = new FakeCa { Pages = { new[] { "old" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;
        gateway.GetProductIds();
        Assert.Equal(1, fake.ListCalls);
        fake.Pages = new List<string[]> { new[] { "old", "created-later" } };

        EnrollmentResult result = await Enroll(gateway, "created-later");

        Assert.Equal(40, result.Status);
        Assert.Equal(2, fake.ListCalls);
        CreateCertificateRequest sent = Assert.Single(fake.Creates);
        Assert.EndsWith("/certificateTemplates/created-later", sent.Certificate.CertificateTemplate);
    }

    [Fact]
    public async Task Cache_AnIdStillUnknownAfterTheReread_IsRefused_AfterExactlyOneExtraRead()
    {
        var fake = new FakeCa { Pages = { new[] { "old" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;
        gateway.GetProductIds();

        EnrollmentResult first = await Enroll(gateway, "never-existed");
        Assert.Equal(11, first.Status);
        Assert.Equal(2, fake.ListCalls);

        await Enroll(gateway, "never-existed");   // each unknown id costs one more read
        Assert.Equal(3, fake.ListCalls);
        Assert.Empty(fake.Creates);
    }

    // ---- the list cannot be read -----------------------------------------------------------------------------------------

    [Fact]
    public void ReadFailure_GetProductIds_IsTheSameRpcExceptionAsBefore()
    {
        var failure = new RpcException(new Status(StatusCode.PermissionDenied, "no"));
        var fake = new FakeCa { ListFailure = failure };

        RpcException ex = Assert.Throws<RpcException>(() => Make(fake).Gateway.GetProductIds());

        Assert.Same(failure, ex);
    }

    [Fact]
    public void ReadFailure_AnOtherExceptionType_IsPassedOnToo()
    {
        var failure = new InvalidOperationException("boom");
        var fake = new FakeCa { ListFailure = failure };

        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => Make(fake).Gateway.GetProductIds()));
    }

    [Fact]
    public void ReadFailure_AnOlderListThatWasRead_IsNotUsedInItsPlace()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake, cacheTime: TimeSpan.Zero).Gateway;
        Assert.Equal(new[] { "a", "Default" }, gateway.GetProductIds());
        fake.ListFailure = new RpcException(new Status(StatusCode.Unavailable, "down"));

        Assert.Throws<RpcException>(() => gateway.GetProductIds());
    }

    [Fact]
    public async Task ReadFailure_Enroll_SkipsTheProductCheck_WithAWarning_AndIssues()
    {
        var fake = new FakeCa { ListFailure = new RpcException(new Status(StatusCode.PermissionDenied, "no")) };
        EnrollmentResult? result = null;

        // The plugin is built inside the capture: the toolkit takes its logger when the plugin is constructed.
        var lines = await M4Support.CaptureLogs(async () => result = await Enroll(Make(fake).Gateway, "whatever-template"));

        Assert.Equal(40, result!.Status);
        CreateCertificateRequest sent = Assert.Single(fake.Creates);
        Assert.EndsWith("/certificateTemplates/whatever-template", sent.Certificate.CertificateTemplate);   // the id goes to GCP as before
        string warning = Assert.Single(lines, l => l.Level == LogLevel.Warning && l.Text.Contains("product list could not be read")).Text;
        Assert.Contains("'whatever-template' is not checked here", warning);
    }

    [Fact]
    public async Task ReadFailure_ProductValidation_SkipsTheCheck_WithAWarning()
    {
        var fake = new FakeCa { ListFailure = new RpcException(new Status(StatusCode.PermissionDenied, "no")) };

        var lines = await M4Support.CaptureLogs(() => Make(fake).Gateway.ValidateProductInfo(Product("anything", new Dictionary<string, string>()), new Dictionary<string, object>()));

        Assert.Contains(lines, l => l.Level == LogLevel.Warning && l.Text.Contains("product list could not be read"));
    }

    // ---- disabled and not initialized ------------------------------------------------------------------------------------

    [Fact]
    public void Disabled_GetProductIds_IsEmpty_AndNoClientIsBuilt()
    {
        // Before: NullReferenceException (no client was built for a disabled CA, baseline S3).
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        var made = Make(fake, enabled: false);

        Assert.Empty(made.Gateway.GetProductIds());
        Assert.Equal(0, made.ClientsBuilt);
        Assert.Equal(0, fake.ListCalls);
    }

    [Fact]
    public void NotInitialized_GetProductIds_IsEmpty_AndNothingIsCalled()
    {
        // Before: NullReferenceException.
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        var made = Make(fake, initialize: false);

        Assert.Empty(made.Gateway.GetProductIds());
        Assert.Equal(0, made.ClientsBuilt);
        Assert.Equal(0, fake.ListCalls);
    }

    [Theory]
    [InlineData("Default")]
    [InlineData("a template that is not in any list")]
    public async Task Disabled_ProductValidation_AcceptsAnyId_AsBefore_AndBuildsNoClient(string id)
    {
        var fake = new FakeCa();
        var made = Make(fake, enabled: false);

        await made.Gateway.ValidateProductInfo(Product(id, new Dictionary<string, string>()), new Dictionary<string, object>());

        Assert.Equal(0, made.ClientsBuilt);
        Assert.Equal(0, fake.ListCalls);
    }

    [Fact]
    public async Task Disabled_Enroll_IsStillTheToolkitsRefusal_NoCallToGcp()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        EnrollmentResult result = await Enroll(Make(fake, enabled: false).Gateway, "a");

        Assert.Equal(11, result.Status);
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", result.StatusMessage);
        Assert.Empty(fake.Creates);
        Assert.Equal(0, fake.ListCalls);
    }

    // ---- the product check on enrollment (Proposed, section 14) ----------------------------------------------------------

    [Fact]
    public async Task Enroll_AKnownTemplate_IsIssued_AndTheTemplateIsSent()
    {
        var fake = new FakeCa { Pages = { new[] { "tmpl1", "tmpl2" } } };

        EnrollmentResult result = await Enroll(Make(fake).Gateway, "tmpl2");

        Assert.Equal(40, result.Status);
        Assert.EndsWith("/certificateTemplates/tmpl2", Assert.Single(fake.Creates).Certificate.CertificateTemplate);
    }

    [Fact]
    public async Task Enroll_Default_IsIssuedWithoutATemplate_EvenWhenNoTemplateExists()
    {
        var fake = new FakeCa();

        EnrollmentResult result = await Enroll(Make(fake).Gateway, "Default");

        Assert.Equal(40, result.Status);
        Assert.Equal("", Assert.Single(fake.Creates).Certificate.CertificateTemplate);
    }

    [Fact]
    public async Task Enroll_AnUnknownTemplate_IsRefusedBeforeGcp_WithTheToolkitsText()
    {
        // Before: the id went to GCP as a template path and GCP answered (a Failed result with GCP's text, or an issued
        // certificate if the template existed but was not listed). Now: Failed (11) with the toolkit's text, no create call.
        var fake = new FakeCa { Pages = { new[] { "a", "b" } } };

        EnrollmentResult result = await Enroll(Make(fake).Gateway, "nope");

        Assert.Equal(11, result.Status);
        Assert.Equal("Unknown product 'nope'. Available products: a, b, Default.", result.StatusMessage);
        Assert.Null(result.CARequestID);
        Assert.Empty(fake.Creates);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Enroll_ABlankProductId_IsNotChecked_AsBefore_TheRequestHasNoTemplate(string id)
    {
        // Unlike product validation (which refuses a blank id, below), the base class lets enrollment through with a blank id.
        // The builder treats it as "no template", as it always did.
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        EnrollmentResult result = await Enroll(Make(fake).Gateway, id);

        Assert.Equal(40, result.Status);
        Assert.Equal("", Assert.Single(fake.Creates).Certificate.CertificateTemplate);
    }

    [Theory]
    [InlineData("DEFAULT")]
    [InlineData("default")]
    public async Task Enroll_DefaultInOtherCase_PassesTheCheck_AndIsSentToGcpAsATemplateNamedThat_AsBefore(string id)
    {
        // The toolkit's check ignores case, the plugin's "no template" match does not (baseline D32): the request is what it was.
        var fake = new FakeCa();

        EnrollmentResult result = await Enroll(Make(fake).Gateway, id);

        Assert.Equal(40, result.Status);
        Assert.EndsWith("/certificateTemplates/" + id, Assert.Single(fake.Creates).Certificate.CertificateTemplate);
    }

    [Theory]
    [InlineData(EnrollmentType.New)]
    [InlineData(EnrollmentType.Renew)]
    [InlineData(EnrollmentType.Reissue)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    [InlineData(EnrollmentType.AlternateSSL)]
    public async Task Enroll_EveryEnrollmentType_GetsTheSameResultAsNew_AndTheSameProductCheck(EnrollmentType type)
    {
        var fake = new FakeCa { Pages = { new[] { "tmpl1" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;

        EnrollmentResult asNew = await Enroll(gateway, "tmpl1", EnrollmentType.New);
        EnrollmentResult asType = await Enroll(gateway, "tmpl1", type);
        EnrollmentResult refused = await Enroll(gateway, "nope", type);

        Assert.Equal(asNew.Status, asType.Status);
        Assert.Equal(asNew.CARequestID, asType.CARequestID);
        Assert.Equal(asNew.StatusMessage, asType.StatusMessage);
        Assert.Equal(asNew.Certificate, asType.Certificate);
        Assert.Equal(40, asType.Status);
        Assert.Equal(2, fake.Creates.Count);
        Assert.Equal(11, refused.Status);
        Assert.Equal("Unknown product 'nope'. Available products: tmpl1, Default.", refused.StatusMessage);
    }

    // ---- product validation: what is accepted, and what is new (Proposed) ----------------------------------------------

    [Theory]
    [InlineData("200")]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("abc")]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("30.5")]
    [InlineData("99999999")]
    [InlineData(" 40 ")]
    public async Task Validate_AnyLifetime_IsAccepted_NothingIsRefused_Decided_KeepAndWarn(string lifetime)
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;

        await gateway.ValidateProductInfo(Product("a", new Dictionary<string, string> { ["CertificateLifetimeDays"] = lifetime }), new Dictionary<string, object>());
    }

    [Fact]
    public async Task Validate_ANullLifetimeValue_IsAccepted()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        await Make(fake).Gateway.ValidateProductInfo(Product("a", new Dictionary<string, string> { ["CertificateLifetimeDays"] = null! }), null!);
    }

    [Fact]
    public async Task Validate_ANonNumericLifetime_IsWarnedAbout_InTheLog_NotRepeated()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;

        var lines = await M4Support.CaptureLogs(() => gateway.ValidateProductInfo(Product("a", new Dictionary<string, string> { ["CertificateLifetimeDays"] = "ZZZ-NOT-A-NUMBER" }), null!));

        Assert.Contains(lines, l => l.Level == LogLevel.Warning && l.Text.Contains("CertificateLifetimeDays is not a whole number; using the default validity of 365 days."));
        Assert.DoesNotContain(lines, l => l.Text.Contains("ZZZ-NOT-A-NUMBER"));
    }

    [Fact]
    public async Task Validate_ExtensionParameters_GoThroughTheSameBuilder_BadOnesAreLoggedAndDropped_NotRefused()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;
        var parameters = new Dictionary<string, string>
        {
            ["ExtensionData-1.2.3.4"] = "BQA=",       // good
            ["ExtensionData-1.2.3.5"] = "!!!",        // bad base64
            ["ExtensionData-x.y"] = "BQA=",           // bad OID
            ["ExtensionData-1.2.3.6"] = null!,        // null
            ["ExtensionData-2.5.29.17"] = "BQA=",     // the SAN OID is skipped on purpose
        };

        var lines = await M4Support.CaptureLogs(() => gateway.ValidateProductInfo(Product("a", parameters), null!));

        Assert.Equal(3, lines.Count(l => l.Level == LogLevel.Error && l.Text.Contains("Error processing extension")));
    }

    [Fact]
    public async Task Validate_NullParameters_NullConnectionInfo_AndDefault_AreAccepted()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;

        await gateway.ValidateProductInfo(Product("a", null), null!);
        await gateway.ValidateProductInfo(Product("Default", new Dictionary<string, string>()), new Dictionary<string, object>());
    }

    [Fact]
    public async Task Validate_AnUnknownProduct_IsNowRefused_BusinessException_WithTheList()
    {
        // Before: accepted (the product id was never compared with the list).
        var fake = new FakeCa { Pages = { new[] { "a", "b" } } };

        CaBusinessException ex = await Assert.ThrowsAsync<CaBusinessException>(() =>
            Make(fake).Gateway.ValidateProductInfo(Product("nope", new Dictionary<string, string>()), new Dictionary<string, object>()));

        Assert.Equal("Unknown product 'nope'. Available products: a, b, Default.", ex.Message);
    }

    [Fact]
    public async Task Validate_AKnownProduct_AfterTheCaGainedIt_IsAccepted_ByTheReread()
    {
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        IAnyCAPlugin gateway = Make(fake).Gateway;
        gateway.GetProductIds();
        fake.Pages = new List<string[]> { new[] { "a", "b" } };

        await gateway.ValidateProductInfo(Product("b", new Dictionary<string, string>()), null!);

        Assert.Equal(2, fake.ListCalls);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public async Task Validate_ANullOrEmptyProductId_IsNowRefused(string? id)
    {
        // Before: accepted (the id was taken as a template named "").
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        CaBusinessException ex = await Assert.ThrowsAsync<CaBusinessException>(() =>
            Make(fake).Gateway.ValidateProductInfo(Product(id, new Dictionary<string, string>()), null!));

        Assert.Equal("A product id is required.", ex.Message);
    }

    [Fact]
    public async Task Validate_NullProductInfo_IsNowABusinessException_NotANullReference()
    {
        // Before: NullReferenceException.
        var fake = new FakeCa { Pages = { new[] { "a" } } };

        CaBusinessException ex = await Assert.ThrowsAsync<CaBusinessException>(() => Make(fake).Gateway.ValidateProductInfo(null!, new Dictionary<string, object>()));

        Assert.Equal("A product id is required.", ex.Message);
    }

    [Fact]
    public async Task Validate_BeforeInitialize_IsNowAConfigurationException()
    {
        // Before: accepted (it never needed a client or settings).
        var made = Make(new FakeCa(), initialize: false);

        CaConfigurationException ex = await Assert.ThrowsAsync<CaConfigurationException>(() =>
            made.Gateway.ValidateProductInfo(Product("Default", new Dictionary<string, string>()), null!));

        Assert.Equal("The plugin has not been configured.", ex.Message);
    }

    [Fact]
    public async Task Validate_TheParametersTheBaseClassPasses_AreCaseInsensitive_AndKeepOneOfTwoSpellings_Gap()
    {
        // The Gateway's own dictionary was read with exact-case keys. The base class passes a case-insensitive copy that keeps
        // one of two keys differing in case, so a request carrying both spellings of the lifetime may now be read differently.
        // Observable only in the builder's log lines (validation refuses nothing); pinned here so a change is noticed.
        var fake = new FakeCa { Pages = { new[] { "a" } } };
        var seen = new SeenParameters { ClientFactory = _ => new GCPCASClient(fake, M4Support.Project, M4Support.Location, M4Support.Pool, "") };
        IAnyCAPlugin gateway = seen;
        gateway.Initialize(new Provider(new Dictionary<string, object> { ["LocationId"] = M4Support.Location, ["ProjectId"] = M4Support.Project, ["CAPool"] = M4Support.Pool }), null!);
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["CertificateLifetimeDays"] = "7", ["certificatelifetimedays"] = "9" };

        await gateway.ValidateProductInfo(Product("a", parameters), null!);

        Assert.Equal("a", seen.Id);
        Assert.Single(seen.Parameters!);
    }

    private sealed class SeenParameters : GCPCASCAPlugin
    {
        public string? Id;
        public IReadOnlyDictionary<string, string>? Parameters;
        protected override Task ValidateProductAsync(string productId, IReadOnlyDictionary<string, string> parameters, CancellationToken ct)
        {
            Id = productId;
            Parameters = parameters;
            return base.ValidateProductAsync(productId, parameters, ct);
        }
    }

    // ---- the key never reaches a message or a log line -------------------------------------------------------------------

    [Fact]
    public async Task ServiceAccountKey_NeverAppearsInAnyMessageOrLogLine_OfTheProductPaths()
    {
        string key = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";
        var good = new FakeCa { Pages = { new[] { "a" } } };
        var failing = new FakeCa { ListFailure = new RpcException(new Status(StatusCode.PermissionDenied, "no")) };
        var messages = new List<string>();

        var lines = await M4Support.CaptureLogs(async () =>
        {
            IAnyCAPlugin ok = Make(good, key: key).Gateway;
            IAnyCAPlugin bad = Make(failing, key: key).Gateway;
            messages.AddRange(ok.GetProductIds());
            messages.Add((await Enroll(ok, "nope")).StatusMessage);
            messages.Add((await Enroll(ok, "a")).StatusMessage);
            messages.Add((await Enroll(bad, "x")).StatusMessage);
            messages.Add((await Assert.ThrowsAsync<CaBusinessException>(() => ok.ValidateProductInfo(Product("nope", null), null!))).Message);
            await bad.ValidateProductInfo(Product("x", null), null!);
            messages.Add(Assert.Throws<RpcException>(() => bad.GetProductIds()).Message);
            IAnyCAPlugin off = Make(new FakeCa(), enabled: false, key: key).Gateway;
            messages.AddRange(off.GetProductIds());
            await off.ValidateProductInfo(Product("x", null), null!);
        });

        Assert.DoesNotContain(messages, m => m.Contains(KeyMarker));
        Assert.DoesNotContain(lines, l => l.Text.Contains(KeyMarker));
        Assert.NotEmpty(lines);
    }

    // ---- the annotations: before and after, field by field -------------------------------------------------------------------

    /// <summary>Name, Comments, Hidden, DefaultValue (value and CLR type), Type: the Gateway's view of one setting.</summary>
    private static string Describe(PropertyConfigInfo info)
        => $"Type={info.Type}|Hidden={info.Hidden}|Default=({info.DefaultValue?.GetType().Name ?? "null"}){info.DefaultValue}|Comments={info.Comments}";

    [Fact]
    public void CAAnnotations_AreTheOnesTheGatewayHasAlwaysBeenShown_FieldByField_IncludingTheClrTypeOfTheDefault()
    {
        Dictionary<string, PropertyConfigInfo> shown = new GCPCASCAPlugin().GetCAConnectorAnnotations();

        Assert.Equal(new[] { "LocationId", "ProjectId", "CAPool", "CAId", "Enabled", "ServiceAccountKey", "SubjectSkipPattern" }, shown.Keys.ToArray());
        Assert.Equal("Type=String|Hidden=False|Default=(String)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.LocationId, Describe(shown["LocationId"]));
        Assert.Equal("Type=String|Hidden=False|Default=(String)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.ProjectId, Describe(shown["ProjectId"]));
        Assert.Equal("Type=String|Hidden=False|Default=(String)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.CAPool, Describe(shown["CAPool"]));
        Assert.Equal("Type=String|Hidden=False|Default=(String)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.CAId, Describe(shown["CAId"]));
        Assert.Equal("Type=Boolean|Hidden=False|Default=(Boolean)True|Comments=" + GCPCASPluginConfig.ConfigDescriptions.Enabled, Describe(shown["Enabled"]));
        Assert.Equal("Type=Secret|Hidden=True|Default=(String)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.ServiceAccountKey, Describe(shown["ServiceAccountKey"]));
        // New in 2.0: the toolkit's setting, prefilled with \\ (two characters) and blank meaning off.
        Assert.Equal(@"Type=String|Hidden=False|Default=(String)\\|Comments=" + SettingSchema.Annotations(typeof(GCPCASConfig)).Single(a => a.Name == "SubjectSkipPattern").Description, Describe(shown["SubjectSkipPattern"]));
    }

    [Fact]
    public void CAAnnotations_ThroughTheInterface_AreTheSameAsTheHandWrittenOnes()
    {
        IAnyCAPlugin gateway = new GCPCASCAPlugin();

        Dictionary<string, PropertyConfigInfo> viaInterface = gateway.GetCAConnectorAnnotations();
        Dictionary<string, PropertyConfigInfo> handWritten = GCPCASPluginConfig.GetPluginAnnotations();

        Assert.Equal(handWritten.Keys, viaInterface.Keys);
        foreach (string name in handWritten.Keys)
        {
            Assert.Equal(Describe(handWritten[name]), Describe(viaInterface[name]));
        }
    }

    [Fact]
    public void CAAnnotations_WhatTheBaseClassWouldShow_DiffersInSixFields_ThatNoSettingAttributeCanRemove_ToolkitGap()
    {
        // The base class's own annotations, reached through the base type. If the toolkit ever offers Boolean/Secret types or
        // a bool default, these assertions fail and the hand-written methods can be retired.
        Dictionary<string, PropertyConfigInfo> toolkit = ((CAPluginBase<GCPCASConfig>)new GCPCASCAPlugin()).GetCAConnectorAnnotations();
        Dictionary<string, PropertyConfigInfo> shown = GCPCASPluginConfig.GetPluginAnnotations();

        Assert.Equal(shown.Keys, toolkit.Keys);
        foreach (string same in new[] { "LocationId", "ProjectId", "CAPool", "CAId", "SubjectSkipPattern" })
        {
            Assert.Equal(Describe(shown[same]), Describe(toolkit[same]));
        }
        Assert.Equal("Type=Bool|Hidden=False|Default=(String)true|Comments=" + GCPCASPluginConfig.ConfigDescriptions.Enabled, Describe(toolkit["Enabled"]));
        Assert.Equal(
            "Type=String|Hidden=True|Default=(null)|Comments=" + GCPCASPluginConfig.ConfigDescriptions.ServiceAccountKey + " Secret. Accepts the value itself (least preferred).",
            Describe(toolkit["ServiceAccountKey"]));
    }

    [SettingOverride(nameof(Enabled), Description = "x", Default = true, AnnotationType = "Boolean")]
    private sealed class BooleanTypeConfig : PluginConfigBase { }

    [SettingOverride(nameof(Enabled), Description = "x", Default = true, AnnotationType = "Secret")]
    private sealed class SecretTypeConfig : PluginConfigBase { }

    [SettingOverride(nameof(Enabled), Description = "x", Default = true, AnnotationDefault = "true")]
    private sealed class TextDefaultConfig : PluginConfigBase { }

    [Fact]
    public void CAAnnotations_NoSettingOverrideCanProduceBooleanOrSecretOrABoolDefault_ToolkitGap()
    {
        Assert.Throws<InvalidOperationException>(() => SettingSchema.Annotations(typeof(BooleanTypeConfig)));
        Assert.Throws<InvalidOperationException>(() => SettingSchema.Annotations(typeof(SecretTypeConfig)));
        // AnnotationDefault is text, so the default stays the string "true", never the bool the Gateway has always had.
        Assert.Equal("true", SettingSchema.Annotations(typeof(TextDefaultConfig)).Single(a => a.Name == "Enabled").DefaultValue);
    }

    [Fact]
    public void TemplateAnnotations_AreTheOnesTheGatewayHasAlwaysBeenShown_FieldByField_IncludingTheClrTypeOfTheDefault()
    {
        Dictionary<string, PropertyConfigInfo> shown = new GCPCASCAPlugin().GetTemplateParameterAnnotations();

        KeyValuePair<string, PropertyConfigInfo> entry = Assert.Single(shown);
        Assert.Equal("CertificateLifetimeDays", entry.Key);
        Assert.Equal(
            "Type=Number|Hidden=False|Default=(Int32)365|Comments=The desired lifetime, in days, of the issued certificate. Used by GCP to create the `not_before_time` and `not_after_time` fields in the signed X.509 certificate. If the lifetime extends past the life of any CA in the issuing chain, this value will be truncated. Additionally, if the lifetime extends past the CA Pool's Maximum Lifetime, this value will be truncated accordingly. The default value is 365 days.",
            Describe(entry.Value));
    }

    [Fact]
    public void TemplateAnnotations_WithNoProductConfigType_TheBaseClassShowsNone()
    {
        Assert.Empty(((CAPluginBase<GCPCASConfig>)new GCPCASCAPlugin()).GetTemplateParameterAnnotations());
    }

    public sealed class LifetimeProduct
    {
        [Setting(Description = "The desired lifetime", Default = 365)]
        public int CertificateLifetimeDays { get; set; } = 365;
    }

    private sealed class WithProductType : GCPCASCAPlugin
    {
        public override Type ProductConfigType => typeof(LifetimeProduct);
    }

    [Fact]
    public async Task ProductConfigType_WouldRefuseANonNumericLifetime_AndShowTheDefaultAsText_SoItIsNotUsed_ToolkitGap()
    {
        // The XML calls ProductConfigType "used only to generate annotations and docs", but product validation binds it, and
        // a value that is not a number is a business failure. That contradicts the Decided keep-365-and-warn rule. Its
        // annotation default is also the text "365" where the Gateway has always had the number 365.
        var typed = new WithProductType { ClientFactory = _ => new GCPCASClient(new FakeCa(), M4Support.Project, M4Support.Location, M4Support.Pool, "") };
        KeyValuePair<string, PropertyConfigInfo> annotation = Assert.Single(((CAPluginBase<GCPCASConfig>)typed).GetTemplateParameterAnnotations());
        Assert.Equal("Number", annotation.Value.Type);
        Assert.Equal("365", annotation.Value.DefaultValue);   // a string

        IAnyCAPlugin gateway = typed;
        gateway.Initialize(new Provider(new Dictionary<string, object> { ["LocationId"] = M4Support.Location, ["ProjectId"] = M4Support.Project, ["CAPool"] = M4Support.Pool }), null!);

        CaBusinessException ex = await Assert.ThrowsAsync<CaBusinessException>(() =>
            gateway.ValidateProductInfo(Product("Default", new Dictionary<string, string> { ["CertificateLifetimeDays"] = "abc" }), null!));
        Assert.Contains("CertificateLifetimeDays", ex.Message);
    }
}
