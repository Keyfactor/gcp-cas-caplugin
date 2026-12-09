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

using System.Globalization;
using System.Text.RegularExpressions;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.CAPlugin.Toolkit.Testing;
using Certificate = Google.Cloud.Security.PrivateCA.V1.Certificate;
using GoogleRevocationReason = Google.Cloud.Security.PrivateCA.V1.RevocationReason;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests.Conformance;

/// <summary>
/// A Certificate Authority Service at the Google client seam, for the conformance suite: it answers the calls the plugin's
/// real <c>GCPCASClient</c> makes, in memory, and signs the CSR it receives for real with the toolkit's <see cref="FakeCa"/>,
/// so the certificate it returns chains to the fake root and parses. There is no network and no credential.
/// </summary>
/// <remarks>
/// <para>
/// It behaves like GCP where the baseline says how, and says so in each member. What the baseline does not know is
/// marked as such below; the fake takes the plugin's own request at its word there, so the suite proves the plugin and the
/// fake agree, not that GCP agrees (baseline Q7, section 6.10 item 3 and section 9.2).
/// </para>
/// <para>
/// GCP issues at once: <c>CreateCertificate</c> returns the signed certificate, never a pending one, so there is no
/// "issue later" switch.
/// </para>
/// </remarks>
internal sealed class FakeGcpCas : CertificateAuthorityServiceClient
{
    public const string Project = "conformance-project";
    public const string Location = "europe-west3";
    public const string OtherLocation = "us-east1";
    public const string Pool = "conformance-pool";
    public const string CaId = "conformance-ca";

    /// <summary>Certificates a list call returns per page (small, so every list is paged).</summary>
    public int ListPageSize { get; set; } = 2;

    /// <summary>Templates per location (baseline section 4: templates belong to a project and a location, not to a pool or a CA).</summary>
    public Dictionary<string, string[]> TemplatesByLocation { get; } = new()
    {
        [Location] = new[] { "conformance-tls", "conformance-client" },
        [OtherLocation] = new[] { "template-of-the-other-location" },
    };

    private sealed class Stored
    {
        public required Certificate Certificate { get; init; }
        public required string SerialHex { get; init; }
    }

    private readonly object _gate = new();
    private readonly FakeCa _signer = new("Fake GCP CAS Issuing CA");
    private readonly Dictionary<string, Stored> _certificates = new();
    private readonly List<string> _order = new();
    private readonly List<string> _calls = new();

    /// <summary>The names of the calls the fake received, in order.</summary>
    public IReadOnlyList<string> Calls
    {
        get
        {
            lock (_gate)
            {
                return _calls.ToArray();
            }
        }
    }

    private static RpcException Failure(StatusCode code, string detail) => new(new Status(code, detail));

    private void Record(string call)
    {
        lock (_gate)
        {
            _calls.Add(call);
        }
    }

    // ---- validate and ping -------------------------------------------------------------------------------------------------

    public override Task<CaPool> GetCaPoolAsync(GetCaPoolRequest request, CallSettings callSettings = null!)
    {
        Record("GetCaPool");
        string expected = new CaPoolName(Project, Location, Pool).ToString();
        if (request.Name != expected)
        {
            return Task.FromException<CaPool>(Failure(StatusCode.NotFound, "The CA pool does not exist."));
        }

        return Task.FromResult(new CaPool { Name = expected, Tier = CaPool.Types.Tier.Enterprise });
    }

    public override Task<CertificateAuthority> GetCertificateAuthorityAsync(GetCertificateAuthorityRequest request, CallSettings callSettings = null!)
    {
        Record("GetCertificateAuthority");
        string expected = new CertificateAuthorityName(Project, Location, Pool, CaId).ToString();
        if (request.Name != expected)
        {
            return Task.FromException<CertificateAuthority>(Failure(StatusCode.NotFound, "The certificate authority does not exist."));
        }

        return Task.FromResult(new CertificateAuthority
        {
            Name = expected,
            State = CertificateAuthority.Types.State.Enabled,
            Tier = CaPool.Types.Tier.Enterprise,
        });
    }

    // ---- enrollment --------------------------------------------------------------------------------------------------------

    public override Task<Certificate> CreateCertificateAsync(CreateCertificateRequest request, CallSettings callSettings = null!)
    {
        Record("CreateCertificate");
        try
        {
            return Task.FromResult(Create(request));
        }
        catch (RpcException failure)
        {
            return Task.FromException<Certificate>(failure);
        }
    }

    private Certificate Create(CreateCertificateRequest request)
    {
        if (request.Parent != new CaPoolName(Project, Location, Pool).ToString())
        {
            throw Failure(StatusCode.NotFound, "The CA pool does not exist.");
        }

        if (string.IsNullOrEmpty(request.CertificateId))
        {
            throw Failure(StatusCode.InvalidArgument, "certificate_id is required.");
        }

        if (!string.IsNullOrEmpty(request.IssuingCertificateAuthorityId) && request.IssuingCertificateAuthorityId != CaId)
        {
            throw Failure(StatusCode.NotFound, "The issuing certificate authority does not exist.");
        }

        string template = request.Certificate?.CertificateTemplate ?? "";
        if (template.Length > 0 && !TemplateExists(template))
        {
            throw Failure(StatusCode.NotFound, "The certificate template does not exist.");
        }

        // The plugin puts the CSR text in config.public_key.key (baseline 6.5 item 4, Q7). Whether GCP accepts that is
        // UNVERIFIED; the fake reads it from there because that is where the plugin sends it.
        string csr = request.Certificate?.Config?.PublicKey?.Key?.ToStringUtf8() ?? "";
        TimeSpan? lifetime = request.Certificate?.Lifetime == null ? null : request.Certificate.Lifetime.ToTimeSpan();

        IssuedCertificate issued;
        try
        {
            issued = _signer.Sign(csr, lifetime);
        }
        catch (Exception)
        {
            // What the signer throws for text it cannot read is not documented.
            throw Failure(StatusCode.InvalidArgument, "The certificate request could not be read.");
        }

        var name = new CertificateName(Project, Location, Pool, request.CertificateId);
        var now = Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow);
        var certificate = new Certificate
        {
            Name = name.ToString(),
            PemCertificate = issued.Pem,
            IssuerCertificateAuthority = new CertificateAuthorityName(Project, Location, Pool, CaId).ToString(),
            CreateTime = now,
            UpdateTime = now,
        };
        certificate.PemCertificateChain.Add(_signer.RootPem);
        if (template.Length > 0)
        {
            certificate.CertificateTemplate = template;
        }

        lock (_gate)
        {
            // GCP: a certificate id is unique within a location (SDK documentation, baseline section 14, retry rows).
            if (_certificates.ContainsKey(request.CertificateId))
            {
                throw Failure(StatusCode.AlreadyExists, "A certificate with this id already exists.");
            }

            _certificates[request.CertificateId] = new Stored { Certificate = certificate, SerialHex = issued.SerialHex };
            _order.Add(request.CertificateId);
            return certificate.Clone();
        }
    }

    private bool TemplateExists(string template)
    {
        try
        {
            CertificateTemplateName name = CertificateTemplateName.Parse(template);
            return name.ProjectId == Project
                && TemplatesByLocation.TryGetValue(name.LocationId, out string[]? ids)
                && ids.Contains(name.CertificateTemplateId);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    // ---- one record --------------------------------------------------------------------------------------------------------

    public override Task<Certificate> GetCertificateAsync(GetCertificateRequest request, CallSettings callSettings = null!)
    {
        Record("GetCertificate");
        try
        {
            lock (_gate)
            {
                return Task.FromResult(Find(request.Name).Certificate.Clone());
            }
        }
        catch (RpcException failure)
        {
            return Task.FromException<Certificate>(failure);
        }
    }

    /// <summary>The stored certificate for a resource name; an id GCP does not hold is <c>NotFound</c> (baseline 6.8).</summary>
    private Stored Find(string resourceName)
    {
        CertificateName name;
        try
        {
            name = CertificateName.Parse(resourceName);
        }
        catch (FormatException)
        {
            throw Failure(StatusCode.InvalidArgument, "The certificate name is not valid.");
        }

        if (name.ProjectId != Project || name.LocationId != Location || name.CaPoolId != Pool
            || !_certificates.TryGetValue(name.CertificateId, out Stored? stored))
        {
            throw Failure(StatusCode.NotFound, "The certificate does not exist.");
        }

        return stored;
    }

    // ---- revocation --------------------------------------------------------------------------------------------------------

    public override Task<Certificate> RevokeCertificateAsync(RevokeCertificateRequest request, CallSettings callSettings = null!)
    {
        Record("RevokeCertificate");
        try
        {
            lock (_gate)
            {
                Stored stored = Find(request.Name);
                if (stored.Certificate.RevocationDetails != null)
                {
                    // What GCP really answers is UNVERIFIED (baseline 6.9, section 14 retry rows); the task states the shape.
                    throw Failure(StatusCode.FailedPrecondition, "The certificate is already revoked.");
                }

                var now = Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow);
                stored.Certificate.RevocationDetails = new Certificate.Types.RevocationDetails
                {
                    RevocationState = request.Reason,
                    RevocationTime = now,
                };
                stored.Certificate.UpdateTime = now;
                _signer.Revoke(stored.SerialHex, (int)request.Reason);
                return Task.FromResult(stored.Certificate.Clone());
            }
        }
        catch (RpcException failure)
        {
            return Task.FromException<Certificate>(failure);
        }
    }

    // ---- synchronization ---------------------------------------------------------------------------------------------------

    public override PagedAsyncEnumerable<ListCertificatesResponse, Certificate> ListCertificatesAsync(ListCertificatesRequest request, CallSettings callSettings = null!)
    {
        Record("ListCertificates");
        if (request.Parent != new CaPoolName(Project, Location, Pool).ToString())
        {
            throw Failure(StatusCode.NotFound, "The CA pool does not exist.");
        }

        // The only filter the plugin sends is  update_time >= "<UTC time>"  (baseline 6.10 step 3). Whether GCP accepts
        // that syntax as written is UNVERIFIED (only the skipped integration tests exercise it); the fake accepts exactly it.
        DateTimeOffset? since = null;
        if (!string.IsNullOrEmpty(request.Filter))
        {
            Match match = Regex.Match(request.Filter, "^update_time >= \"?(?<time>[^\"]+)\"?$");
            if (!match.Success
                || !DateTimeOffset.TryParse(match.Groups["time"].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset parsed))
            {
                throw Failure(StatusCode.InvalidArgument, "The filter is not valid.");
            }

            since = parsed;
        }

        List<Certificate> matching;
        lock (_gate)
        {
            matching = _order
                .Select(id => _certificates[id].Certificate)
                .Where(c => since == null || c.UpdateTime.ToDateTimeOffset() >= since)
                .Select(c => c.Clone())
                .ToList();
        }

        return new Paged(matching, ListPageSize);
    }

    private sealed class Paged : PagedAsyncEnumerable<ListCertificatesResponse, Certificate>
    {
        private readonly List<Certificate> _all;
        private readonly int _pageSize;

        public Paged(List<Certificate> all, int pageSize)
        {
            _all = all;
            _pageSize = pageSize;
        }

        public override async IAsyncEnumerable<ListCertificatesResponse> AsRawResponses()
        {
            int offset = 0;
            do
            {
                await Task.Yield();
                var page = new ListCertificatesResponse();
                page.Certificates.AddRange(_all.Skip(offset).Take(_pageSize));
                offset += _pageSize;
                page.NextPageToken = offset < _all.Count ? "offset-" + offset : "";
                yield return page;
            } while (offset < _all.Count);
        }

        public override async IAsyncEnumerator<Certificate> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            await foreach (ListCertificatesResponse page in AsRawResponses())
            {
                foreach (Certificate certificate in page.Certificates)
                {
                    yield return certificate;
                }
            }
        }
    }

    // ---- products ----------------------------------------------------------------------------------------------------------

    public override PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate> ListCertificateTemplatesAsync(ListCertificateTemplatesRequest request, CallSettings callSettings = null!)
    {
        Record("ListCertificateTemplates");
        string[] ids = Array.Empty<string>();
        foreach (KeyValuePair<string, string[]> location in TemplatesByLocation)
        {
            if (request.Parent == $"projects/{Project}/locations/{location.Key}")
            {
                ids = location.Value;
            }
        }

        var templates = ids
            .Select(id => new CertificateTemplate { CertificateTemplateName = new CertificateTemplateName(Project, request.Parent.Split('/').Last(), id) })
            .ToList();
        return new TemplatePaged(templates);
    }

    private sealed class TemplatePaged : PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate>
    {
        private readonly List<CertificateTemplate> _all;

        public TemplatePaged(List<CertificateTemplate> all)
        {
            _all = all;
        }

        // One template a page, so that every list of templates is paged.
        public override async IAsyncEnumerable<ListCertificateTemplatesResponse> AsRawResponses()
        {
            if (_all.Count == 0)
            {
                yield return new ListCertificateTemplatesResponse();
                yield break;
            }

            for (int i = 0; i < _all.Count; i++)
            {
                await Task.Yield();
                var page = new ListCertificateTemplatesResponse { NextPageToken = i + 1 < _all.Count ? "template-" + (i + 1) : "" };
                page.CertificateTemplates.Add(_all[i]);
                yield return page;
            }
        }

        public override async IAsyncEnumerator<CertificateTemplate> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            await foreach (ListCertificateTemplatesResponse page in AsRawResponses())
            {
                foreach (CertificateTemplate template in page.CertificateTemplates)
                {
                    yield return template;
                }
            }
        }
    }
}
