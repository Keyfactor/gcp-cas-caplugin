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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>Shared fakes for the stage M4 tests (statuses, request ids, certificate parsing).</summary>
internal static class M4Support
{
    internal const string Project = "test-project";
    internal const string Location = "europe-west3";
    internal const string Pool = "test-pool";

    internal static GCPCASClient Client(CertificateAuthorityServiceClient fake) => new(fake, Project, Location, Pool, "");

    internal static CertificateName Name(string id) => new(Project, Location, Pool, id);

    /// <summary>Runs <paramref name="body"/> with every log line captured.</summary>
    internal static async Task<List<(LogLevel Level, string Text)>> CaptureLogs(Func<Task> body)
    {
        var lines = new ConcurrentQueue<(LogLevel, string)>();
        LogHandler.Factory = LoggerFactory.Create(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(new CapturingProvider(lines)));
        try
        {
            await body();
        }
        finally
        {
            // LogHandler.Factory has no getter, so the earlier factory cannot be put back: leave one with no providers.
            LogHandler.Factory = LoggerFactory.Create(_ => { });
        }
        return lines.ToList();
    }

    /// <summary>Runs a sync of the given certificates and returns what reached the buffer.</summary>
    internal static async Task<List<AnyCAPluginCertificate>> Sync(params Certificate[] certificates)
    {
        var page = new ListCertificatesResponse();
        page.Certificates.AddRange(certificates);
        var fake = new FakeCasClient { Pages = { page } };
        using var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        await Client(fake).DownloadAllIssuedCertificates(buffer, CancellationToken.None);
        Assert.True(buffer.IsAddingCompleted);
        return buffer.ToList();
    }

    internal sealed class BuilderStub : ICreateCertificateRequestBuilder
    {
        public ICreateCertificateRequestBuilder WithCsr(string csr) => this;
        public ICreateCertificateRequestBuilder WithSubject(string subject) => this;
        public ICreateCertificateRequestBuilder WithSans(Dictionary<string, string[]> san) => this;
        public ICreateCertificateRequestBuilder WithEnrollmentProductInfo(EnrollmentProductInfo productInfo) => this;
        public ICreateCertificateRequestBuilder WithRequestFormat(RequestFormat requestFormat) => this;
        public ICreateCertificateRequestBuilder WithEnrollmentType(EnrollmentType enrollmentType) => this;
        public CreateCertificateRequest Build(string locationId, string projectId, string caPool, string caId) => new()
        {
            CertificateId = "11111111-2222-3333-4444-555555555555",
        };
    }

    /// <summary>Real self-signed and chained certificates, generated at run time (nothing is stored).</summary>
    internal static class Pki
    {
        internal static X509Certificate2 Make(string commonName, X509Certificate2? issuer = null, bool isCa = false, int days = 30)
        {
            var rsa = RSA.Create(2048); // kept alive: the returned certificate owns this key
            var name = new X500DistinguishedNameBuilder();
            name.AddCommonName(commonName);
            var request = new CertificateRequest(name.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
            DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            DateTimeOffset notAfter = DateTimeOffset.UtcNow.AddDays(days);
            if (issuer == null)
            {
                return request.CreateSelfSigned(notBefore, notAfter);
            }
            // A certificate may not outlive its issuer; the issuer's dates are rounded to whole seconds, so clamp
            // instead of relying on the clock (the unclamped dates failed about one run in a few).
            DateTimeOffset issuerNotAfter = new DateTimeOffset(issuer.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            DateTimeOffset issuerNotBefore = new DateTimeOffset(issuer.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            if (notAfter > issuerNotAfter) notAfter = issuerNotAfter;
            if (notBefore < issuerNotBefore) notBefore = issuerNotBefore;
            byte[] serial = RandomNumberGenerator.GetBytes(8);
            serial[0] &= 0x7f;
            using X509Certificate2 publicOnly = request.Create(issuer, notBefore, notAfter, serial);
            return publicOnly.CopyWithPrivateKey(rsa);
        }

        internal static string Pem(X509Certificate2 certificate) => certificate.ExportCertificatePem();
    }

    /// <summary>Fake gRPC client: canned list pages, one certificate for get/create, or an exception for create.</summary>
    internal sealed class FakeCasClient : CertificateAuthorityServiceClient
    {
        public List<ListCertificatesResponse> Pages { get; } = new();
        public Certificate? Certificate { get; set; }
        public Exception? CreateFailure { get; set; }
        public List<string> Calls { get; } = new();
        public List<object> Requests { get; } = new();

        public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
        {
            Calls.Add("GetCertificate");
            Requests.Add(request);
            return Task.FromResult(Certificate!);
        }

        public override Task<Certificate> CreateCertificateAsync(CreateCertificateRequest request, CallSettings callSettings = null!)
        {
            Calls.Add("CreateCertificate");
            Requests.Add(request);
            if (CreateFailure != null)
            {
                return Task.FromException<Certificate>(CreateFailure);
            }
            return Task.FromResult(Certificate!);
        }

        public override PagedAsyncEnumerable<ListCertificatesResponse, Certificate> ListCertificatesAsync(ListCertificatesRequest request, CallSettings callSettings = null!)
        {
            Calls.Add("ListCertificates");
            return new FakePaged(Pages);
        }
    }

    private sealed class FakePaged : PagedAsyncEnumerable<ListCertificatesResponse, Certificate>
    {
        private readonly IReadOnlyList<ListCertificatesResponse> _pages;
        public FakePaged(IReadOnlyList<ListCertificatesResponse> pages) => _pages = pages;

        public override async IAsyncEnumerable<ListCertificatesResponse> AsRawResponses()
        {
            foreach (ListCertificatesResponse page in _pages)
            {
                await Task.Yield();
                yield return page;
            }
        }

        public override async IAsyncEnumerator<Certificate> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            foreach (ListCertificatesResponse page in _pages)
            {
                foreach (Certificate certificate in page.Certificates)
                {
                    await Task.Yield();
                    yield return certificate;
                }
            }
        }
    }

    private sealed class CapturingProvider : ILoggerProvider
    {
        private readonly ConcurrentQueue<(LogLevel, string)> _lines;
        public CapturingProvider(ConcurrentQueue<(LogLevel, string)> lines) => _lines = lines;
        public ILogger CreateLogger(string categoryName) => new CapturingLogger(_lines);
        public void Dispose() { }

        private sealed class CapturingLogger : ILogger
        {
            private readonly ConcurrentQueue<(LogLevel, string)> _lines;
            public CapturingLogger(ConcurrentQueue<(LogLevel, string)> lines) => _lines = lines;
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => _lines.Enqueue((logLevel, formatter(state, exception)));
        }
    }
}
