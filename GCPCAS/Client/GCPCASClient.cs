/*
Copyright © 2025 Keyfactor

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

/// <summary>
/// Class <c>GCPCASClient</c> implements <see cref="IGCPCASClient"/> to provide a standard set of certificate-based operations on a GCP CAS specified by a Project ID, Location ID, CA Pool ID, and CA ID.
/// </summary>
///
/// <remarks><c>GCPCASClient</c> wraps a <see cref="Google.Cloud.Security.PrivateCA.V1.CertificateAuthorityServiceClient"/>. As such, valid <see langword="GCP Application Default Credentials" href="https://cloud.google.com/docs/authentication/application-default-credentials"/> must be configured before this class is used.</remarks>
public class GCPCASClient : IGCPCASClient
{
    private ILogger _logger;
    private CertificateAuthorityServiceClient _client;

    string _projectId;
    string _locationId;
    string _caPool;
    string _caId;

    /// <summary>
    /// Initializes a new instance of the <see cref="GCPCASClient"/> class.
    /// </summary>
    /// <param name="locationId">The GCP location ID where the project containing the target GCP CAS CA is located. For example, <c>us-central1</c>.</param>
    /// <param name="projectId">The GCP project ID where the target GCP CAS CA is located</param>
    /// <param name="caPool">The CA Pool ID in GCP CAS to use for certificate operations. If the CA Pool has resource name <c>projects/my-project/locations/us-central1/caPools/my-pool</c>, this field should be set to <c>my-pool</c></param>
    /// <param name="caId">The CA ID of a CA in the same CA Pool as CAPool. For example, to issue certificates from a CA with resource name <c>projects/my-project/locations/us-central1/caPools/my-pool/certificateAuthorities/my-ca</c>, this field should be set to <c>my-ca</c>.</param>
    /// <param name="serviceAccountKey">Optional JSON service account key. When provided, used instead of Application Default Credentials.</param>
    public GCPCASClient(string locationId, string projectId, string caPool, string caId, string serviceAccountKey = null)
    {
        _logger = LogHandler.GetClassLogger<GCPCASClient>();
        _logger.MethodEntry();
        _logger.LogDebug($"Creating GCP CA Services Client with Location: {locationId}, Project ID: {projectId}, CA Pool: {caPool}, CA ID: {caId}");

        this._projectId = projectId;
        this._locationId = locationId;
        this._caPool = caPool;
        this._caId = caId;

        var builder = new CertificateAuthorityServiceClientBuilder();
        if (!string.IsNullOrEmpty(serviceAccountKey))
        {
            _logger.LogTrace("Using provided service account key JSON for authentication");
            builder.JsonCredentials = serviceAccountKey;
        }
        else
        {
            _logger.LogTrace($"Setting up a {typeof(CertificateAuthorityServiceClient).ToString()} using Application Default Credentials");
        }

        try
        {
            _client = builder.Build();
        }
        catch (Exception ex) when (!string.IsNullOrEmpty(serviceAccountKey))
        {
            // Google's error text for a key it cannot use can repeat a field of the key (for example "Unrecognized
            // credential type <the key's type value>"), and the toolkit logs a failed operation's exception with its text
            // and inner exceptions. Neither is passed on, so nothing from the key reaches the Gateway or a log.
            throw new InvalidOperationException(KeyNotUsableMessage(ex));
        }
        _logger.MethodExit();
    }

    /// <summary>
    /// The text thrown when Google cannot build a client from the configured service account key. It names the kind of
    /// failure Google reported (the exception's type) and nothing from Google's message, which can quote the key.
    /// </summary>
    internal static string KeyNotUsableMessage(Exception googleFailure) =>
        $"The ServiceAccountKey could not be used as a Google credential ({googleFailure.GetType().Name}). Google's error text is not shown because it can repeat part of the key. Check that the value is the JSON key file of a service account, as downloaded from GCP.";

    /// <summary>
    /// Test-only constructor that injects a pre-built <see cref="CertificateAuthorityServiceClient"/> (real or
    /// fake) instead of building a credentialed one. Lets the sync loop be exercised
    /// without GCP credentials. Not for production use.
    /// </summary>
    internal GCPCASClient(CertificateAuthorityServiceClient client, string projectId, string locationId, string caPool, string caId = "")
    {
        _logger = LogHandler.GetClassLogger<GCPCASClient>();
        _client = client;
        _projectId = projectId;
        _locationId = locationId;
        _caPool = caPool;
        _caId = caId;
    }

    public override string ToString()
    {
        return $"[locationId={_locationId} projectId={_projectId} caPool={_caPool} caId={_caId}]";
    }

    /// <summary>
    /// Attempts to connect to the GCP CAS service to verify connectivity. Verifies that the GCP Application Default Credentials are properly configured.
    /// </summary>
    /// <returns>
    /// Returns nothing if the connection is successful.
    /// </returns>
    /// <exception cref="Exception">Thrown if the GCP Application Default Credentials are not properly configured, if the GCP CAS CA Pool/CA is not found/is not compatible, or if the <see cref="GCPCASClient"/> was not enabled via the <see cref="Enable"/> method.</exception>
    public async Task ValidateConnection(CancellationToken cancelToken)
    {
        _logger.MethodEntry();

        // Only the token is set: retry and timeout stay the SDK defaults (CallSettings merge leaves them alone).
        CallSettings settings = CallSettings.FromCancellationToken(cancelToken);

        if (string.IsNullOrEmpty(_caId))
        {
            _logger.LogTrace($"Validating CA Pool {_caPool} since no specific CA ID was provided");

            CaPoolName poolName = new CaPoolName(_projectId, _locationId, _caPool);
            CaPool pool = await _client.GetCaPoolAsync(poolName, settings);

            if (pool.Tier != CaPool.Types.Tier.Enterprise)
            {
                string error = $"CA Pool {_caPool} is in Tier {pool.Tier}, expected {CaPool.Types.Tier.Enterprise}.";
                _logger.LogError(error);
                throw new Exception(error);
            }

            _logger.LogDebug($"CA Pool {_caPool} is Enterprise tier and valid.");
            _logger.MethodExit();
            return;
        }

        _logger.LogTrace($"Searching for CA called {_caId} in CA Pool {_caPool}");
        CertificateAuthorityName caName = new CertificateAuthorityName(_projectId, _locationId, _caPool, _caId);
        CertificateAuthority ca = await _client.GetCertificateAuthorityAsync(caName, settings);

        _logger.LogDebug($"Found CA {ca.CertificateAuthorityName.CertificateAuthorityId} in CA Pool {ca.CertificateAuthorityName.CaPoolId}");

        if (ca.State != CertificateAuthority.Types.State.Enabled)
        {
            string error = $"CA {_caId} is in state {ca.State}. Expected Enabled.";
            _logger.LogError(error);
            throw new Exception(error);
        }

        if (ca.Tier != CaPool.Types.Tier.Enterprise)
        {
            string error = $"CA {_caId} is in tier {ca.Tier}. Only Enterprise tier is supported.";
            _logger.LogError(error);
            throw new Exception(error);
        }

        _logger.LogDebug($"{nameof(GCPCASClient)} is compatible with CA {_caId} in Pool {_caPool}.");
        _logger.MethodExit();
    }


    /// <summary>
    /// Reads the certificates of the pool from GCP and hands them on one at a time, in the order GCP lists them. This is the
    /// listing the toolkit's synchronization consumes (<see cref="GCPCASCAPlugin"/> turns each one into a record); it does
    /// not touch the Gateway's buffer, and the toolkit completes that buffer whatever happens here.
    /// </summary>
    /// <remarks>
    /// Nothing happens until the first item is asked for (an iterator), so the enabled check and every failure before the
    /// first page are thrown from the first <c>MoveNextAsync</c>. A certificate of another CA (when <c>CAId</c> is set) and a
    /// certificate whose subject the Gateway could not parse are not returned (the second is logged at Error as [SYNC-SKIP]).
    /// </remarks>
    /// <param name="issuedAfter">
    /// When given, only certificates with <c>update_time</c> at or after this time are listed (filter string unchanged:
    /// <c>update_time >= {Timestamp}</c> from the time converted to UTC).
    /// </param>
    /// <param name="cancelToken">Passed to the Google SDK as the only call setting.</param>
    public async IAsyncEnumerable<AnyCAPluginCertificate> ListIssuedCertificates(DateTime? issuedAfter, [EnumeratorCancellation] CancellationToken cancelToken)
    {
        await foreach (ListedCertificate listed in ListCore(issuedAfter, applySubjectGuard: true, cancelToken))
        {
            yield return listed.Certificate;
        }
    }

    /// <summary>
    /// The same listing for the toolkit's synchronization: the same request, filter and CA filter, but the subject guard is not
    /// applied here and no <c>[SYNC-DIAG] Handed</c> line is logged. The plugin applies the guard through the toolkit's record
    /// check (so a skipped certificate is counted and named in the toolkit's end-of-sync summary) and logs those lines itself.
    /// Each certificate comes with the id of the CA that issued it, for the summary's per-CA counts.
    /// </summary>
    public IAsyncEnumerable<ListedCertificate> ListForToolkitSync(DateTime? issuedAfter, CancellationToken cancelToken) =>
        ListCore(issuedAfter, applySubjectGuard: false, cancelToken);

    private async IAsyncEnumerable<ListedCertificate> ListCore(DateTime? issuedAfter, bool applySubjectGuard, [EnumeratorCancellation] CancellationToken cancelToken)
    {
        _logger.MethodEntry();

        _logger.LogTrace($"Setting up {typeof(ListCertificatesRequest).ToString()} with {this.ToString()}");

        ListCertificatesRequest request = new ListCertificatesRequest
        {
            ParentAsCaPoolName = new CaPoolName(_projectId, _locationId, _caPool),
        };

        string caFilter = null;
        if (!string.IsNullOrEmpty(_caId))
        {
            caFilter = _caId;
            _logger.LogDebug($"Will filter certificates client-side by issuing CA ID: {caFilter}");
        }

        if (issuedAfter != null)
        {
            Timestamp ts = Timestamp.FromDateTime(issuedAfter.Value.ToUniversalTime());
            _logger.LogDebug($"Filtering issued certificates by update_time >= {ts}");
            request.Filter = $"update_time >= {ts}";
        }

        _logger.LogTrace($"Setting up {typeof(CallSettings).ToString()} with provided {typeof(CancellationToken).ToString()} {this.ToString()}");
        CallSettings settings = CallSettings.FromCancellationToken(cancelToken);

        _logger.LogDebug($"Downloading all issued certificates from GCP CAS {this.ToString()}");
        PagedAsyncEnumerable<ListCertificatesResponse, Certificate> certificates = _client.ListCertificatesAsync(request, settings);

        int pageNumber = 0;
        int numberOfCertificates = 0;
        int skippedCertificates = 0;

        try
        {
            await using IAsyncEnumerator<ListCertificatesResponse> pages = certificates.AsRawResponses().GetAsyncEnumerator();
            while (true)
            {
                ListCertificatesResponse response;
                try
                {
                    if (!await pages.MoveNextAsync())
                    {
                        break;
                    }
                    response = pages.Current;
                }
                catch (Exception ex)
                {
                    LogListingFailure(ex);
                    throw;
                }

                if (response.Certificates == null)
                {
                    _logger.LogWarning($"GCP returned null certificate list for page number {pageNumber} - continuing {this.ToString()}");
                    continue;
                }

                foreach (Certificate certificate in response.Certificates)
                {
                    AnyCAPluginCertificate pluginCertificate;
                    bool skippedByGuard;
                    try
                    {
                        pluginCertificate = ConvertForSync(certificate, caFilter, applySubjectGuard, out skippedByGuard);
                    }
                    catch (Exception ex)
                    {
                        LogListingFailure(ex);
                        throw;
                    }

                    if (skippedByGuard)
                    {
                        skippedCertificates++;
                    }
                    if (pluginCertificate == null)
                    {
                        continue;
                    }

                    numberOfCertificates++;
                    _logger.LogDebug($"Found Certificate with name {certificate.CertificateName.CertificateId} {this.ToString()}");
                    yield return new ListedCertificate(pluginCertificate, IssuingCaId(certificate));
                }

                _logger.LogTrace($"Fetched page {pageNumber} - Next Page Token: {response.NextPageToken}");
                pageNumber++;
            }
        }
        finally
        {
            // The buffer is not visible here any more (the toolkit owns it), so the count is the number handed on.
            _logger.LogDebug($"Fetched {numberOfCertificates} certificates from GCP over {pageNumber} pages.");
            if (applySubjectGuard)
                _logger.LogInformation($"[SYNC-DIAG] Handed {numberOfCertificates} certificate(s) to the AnyCA Gateway buffer; skipped {skippedCertificates} certificate(s) with subjects the gateway cannot parse. Review the per-record [SYNC-DIAG]/[SYNC-SKIP] lines above for details.");
        }
        _logger.MethodExit();
    }

    /// <summary>
    /// One listed certificate, ready for the Gateway: <see langword="null"/> when it belongs to another CA or when the
    /// Gateway could not parse its subject (<paramref name="skippedByGuard"/> is then true for the second case).
    /// Any exception (a malformed issuer name, a revocation without a time) is thrown to the caller, as it always was.
    /// </summary>
    private AnyCAPluginCertificate ConvertForSync(Certificate certificate, string caFilter, bool applySubjectGuard, out bool skippedByGuard)
    {
        skippedByGuard = false;
        if (caFilter != null)
        {
            CertificateAuthorityName issuer = CertificateAuthorityName.Parse(certificate.IssuerCertificateAuthority);
            if (issuer.CertificateAuthorityId != caFilter)
            {
                _logger.LogTrace($"Skipping certificate {certificate.CertificateName.CertificateId} - issued by {issuer.CertificateAuthorityId}, not {caFilter}");
                return null;
            }
        }
        AnyCAPluginCertificate pluginCertificate = AnyCAPluginCertificateFromGCPCertificate(certificate);

        // Mirror the subject handling the AnyCA Gateway performs when it builds the
        // /v2/certificate/search response: `new X509Name(true, netCert.Subject)`. That call throws
        // on subjects BouncyCastle cannot re-parse from .NET's string form, which 500s the entire
        // gateway search page and aborts Command's CA sync. Skip such certs here so they never enter
        // the gateway database and can never break the downstream sync.
        if (applySubjectGuard && !GatewayCanParseSubject(pluginCertificate.Certificate, out string subject, out string skipReason))
        {
            skippedByGuard = true;
            _logger.LogError($"[SYNC-SKIP] Skipping certificate {pluginCertificate.CARequestID} - its subject would fail the AnyCA Gateway X509Name parse and abort the sync. Subject='{subject}', reason: {skipReason}");
            return null;
        }

        return pluginCertificate;
    }

    // The id of the issuing CA, from GCP's resource name. Null when GCP gives none or a name that does not parse: the
    // certificate is then left out of the per-CA counts, never out of the sync.
    private static string IssuingCaId(Certificate certificate) =>
        !string.IsNullOrEmpty(certificate.IssuerCertificateAuthority) &&
        CertificateAuthorityName.TryParse(certificate.IssuerCertificateAuthority, out CertificateAuthorityName name)
            ? name.CertificateAuthorityId
            : null;

    private void LogListingFailure(Exception ex)
    {
        if (ex is RpcException rpc && rpc.StatusCode == StatusCode.ResourceExhausted)
        {
            _logger.LogError($"Rate limit exceeded while fetching certificates: {ex.Message}");
        }
        else if (ex is OperationCanceledException)
        {
            _logger.LogWarning("Certificate download operation was canceled.");
        }
        else
        {
            _logger.LogError($"Unexpected error while fetching certificates: {ex.Message}");
        }
    }

    /// <summary>
    /// Downloads all issued certificates and adds them to the provided <see cref="BlockingCollection{T}"/>, completing it
    /// whatever happens once the call has started. The plugin itself no longer uses this (the toolkit's synchronization
    /// reads <see cref="ListIssuedCertificates"/> and owns the buffer); it stays as the seam the existing tests and the
    /// integration tests call.
    /// </summary>
    /// <returns>The number of certificates added.</returns>
    /// <exception cref="Exception">Thrown if the <see cref="BlockingCollection{T}"/> is null or if the operation fails.</exception>
    public async Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null)
    {
        _logger.MethodEntry();

        if (certificatesBuffer == null)
        {
            string message = "Failed to download issued certificates - certificatesBuffer is null";
            _logger.LogError(message);
            throw new ArgumentNullException(nameof(certificatesBuffer), message);
        }

        int numberOfCertificates = 0;
        try
        {
            await foreach (AnyCAPluginCertificate certificate in ListIssuedCertificates(issuedAfter, cancelToken))
            {
                certificatesBuffer.Add(certificate);
                numberOfCertificates++;
            }
        }
        finally
        {
            certificatesBuffer.CompleteAdding();
        }
        _logger.MethodExit();
        return numberOfCertificates;
    }



    /// <summary>
    /// Downloads a certificate with the specified <paramref name="certificateId"/> in PEM format and stores it in a <see cref="AnyCAPluginCertificate"/>.
    /// </summary>
    /// <param name="certificateId">
    /// The Certificate ID of the certificate to download.
    /// </param>
    /// <returns>
    /// Returns a <see cref="Task"/> and task result as a <see cref="AnyCAPluginCertificate"/> containing the downloaded certificate.
    /// </returns>
    public async Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken)
    {
        _logger.MethodEntry();

        _logger.LogDebug($"Downloading certificate with ID {certificateId} {this.ToString()}");

        _logger.LogTrace($"Setting up {typeof(GetCertificateRequest).ToString()} with {this.ToString()} and [certificateId={certificateId}]");
        GetCertificateRequest request = new GetCertificateRequest
        {
            Name = new CertificateName(_projectId, _locationId, _caPool, certificateId).ToString()
        };

        Certificate certificate = await _client.GetCertificateAsync(request, CallSettings.FromCancellationToken(cancelToken));
        _logger.LogTrace("GetCertificateAsync succeeded");
        _logger.MethodExit();
        return AnyCAPluginCertificateFromGCPCertificate(certificate);
    }

    private AnyCAPluginCertificate AnyCAPluginCertificateFromGCPCertificate(Certificate certificate)
    {
        _logger.MethodEntry();
        string productId = "";
        if (certificate.CertificateTemplateAsCertificateTemplateName == null)
        {
            productId = GCPCASPluginConfig.NoTemplateName;
        }
        else
        {
            productId = certificate.CertificateTemplateAsCertificateTemplateName.CertificateTemplateId;
        }

        // Certificate is considered as revoked if and only if RevocationDetails is not null (GCP returns no status word).
        CertStatus state = GcpCertificateStatus.FromRevocationDetails(certificate.RevocationDetails);
        EndEntityStatus status = GcpCertificateStatus.ToGateway(state);

        DateTime? revocationDate = null;
        int? revocationReason = null;
        if (state == CertStatus.Revoked)
        {
            revocationDate = certificate.RevocationDetails.RevocationTime.ToDateTime();
            revocationReason = (int)certificate.RevocationDetails.RevocationState;
        }

        string caRequestId = certificate.CertificateName.CertificateId;
        string pem = certificate.PemCertificate;

        // DIAGNOSTIC: the AnyCA Gateway derives the synced certificate's fingerprint and notBefore
        // (the fields Command's sync gates on) by parsing the content we put in AnyCAPluginCertificate.Certificate.
        // Log the shape of that content and the metadata that *should* be derivable from it, so we can
        // compare against what the Gateway stores / returns to Command on the /v2/certificate/search response.
        LogCertificateContentDiagnostics(caRequestId, pem, status, revocationDate, revocationReason);

        _logger.MethodExit();
        return new AnyCAPluginCertificate
        {
            CARequestID = caRequestId,
            Certificate = pem,
            Status = (int)status,
            ProductID = productId,
            RevocationDate = revocationDate,
            RevocationReason = revocationReason,
        };
    }

    /// <summary>
    /// Emits detailed diagnostics about the certificate content being handed to the AnyCA Gateway.
    /// The Gateway parses <see cref="AnyCAPluginCertificate.Certificate"/> to populate the fingerprint and
    /// notBefore fields that Command's incremental sync (IssuedDateSyncPartitionTracker) gates on. Logging
    /// the raw shape and the parsed metadata here pinpoints whether the plugin is the source of empty/zero
    /// values seen downstream.
    /// </summary>
    private void LogCertificateContentDiagnostics(string caRequestId, string pem, EndEntityStatus status, DateTime? revocationDate, int? revocationReason)
    {
        try
        {
            if (string.IsNullOrEmpty(pem))
            {
                _logger.LogWarning($"[SYNC-DIAG] CARequestID={caRequestId}: PemCertificate is NULL or EMPTY - the Gateway will have no content to derive fingerprint/notBefore from. status={status} revoked={(revocationDate != null)}");
                return;
            }

            bool hasPemArmor = pem.Contains("-----BEGIN");
            _logger.LogTrace($"[SYNC-DIAG] CARequestID={caRequestId}: PemCertificate length={pem.Length}, hasPemArmor={hasPemArmor}, first40='{pem.Substring(0, Math.Min(40, pem.Length)).Replace("\n", "\\n").Replace("\r", "\\r")}'");

            // Parse exactly what the Gateway would parse to derive metadata.
            using var parsed = X509Certificate2.CreateFromPem(pem);
            long notBeforeEpochMs = new DateTimeOffset(parsed.NotBefore.ToUniversalTime()).ToUnixTimeMilliseconds();
            long notAfterEpochMs = new DateTimeOffset(parsed.NotAfter.ToUniversalTime()).ToUnixTimeMilliseconds();

            _logger.LogDebug(
                $"[SYNC-DIAG] CARequestID={caRequestId}: parsed OK -> Thumbprint(fingerprint)={parsed.Thumbprint}, " +
                $"SerialNumber={parsed.SerialNumber}, Subject='{parsed.Subject}', " +
                $"NotBefore={parsed.NotBefore:o} (epochMs={notBeforeEpochMs}), NotAfter={parsed.NotAfter:o} (epochMs={notAfterEpochMs}), " +
                $"status={status}, revoked={(revocationDate != null)}, revocationReason={revocationReason}");
        }
        catch (Exception ex)
        {
            _logger.LogWarning($"[SYNC-DIAG] CARequestID={caRequestId}: FAILED to parse PemCertificate into an X509Certificate2 - the Gateway will likely store an empty fingerprint / notBefore=0 for this record. Error: {ex.Message}");
        }
    }

    /// <summary>
    /// Reproduces the subject parse the AnyCA Gateway performs on its /v2/certificate/search response and
    /// returns <see langword="false"/> for subjects that would abort Command's CA sync, so the plugin can
    /// skip the certificate before it ever enters the gateway database.
    /// </summary>
    /// <remarks>
    /// The gateway builds the search response by handing the certificate subject to
    /// <c>new Org.BouncyCastle.Asn1.X509.X509Name(true, ...)</c>. On a subject BouncyCastle cannot parse
    /// (e.g. a CN ending in a dangling <c>\</c>, as GCP CAS will issue but RFC 4514 forbids) that call throws
    /// "badly formatted directory string", the search page 500s, and Command's sync aborts. This plugin pins
    /// the <em>same</em> BouncyCastle build the gateway uses (see the BouncyCastle.Cryptography reference in
    /// GCPCAS.csproj) and the gateway's own name table (Keyfactor.PKI <c>OIDLookup</c>), so running the identical first parse here throws on the subjects the gateway rejects
    /// and accepts everything it accepts - no heuristic and no guesswork about .NET's escaping. The 1.3.3
    /// guard shipped against an older, lenient BouncyCastle whose parse never threw on these shapes, which is
    /// why they were admitted.
    /// </remarks>
    /// <param name="pem">The PEM certificate content that will be handed to the gateway.</param>
    /// <param name="subject">The parsed .NET subject string, when available (for logging).</param>
    /// <param name="failureReason">The parse failure message when the subject (or PEM) cannot be parsed;
    /// <see langword="null"/> when the subject is safe.</param>
    /// <returns><see langword="true"/> if the gateway can parse the subject; otherwise <see langword="false"/>.</returns>
    internal static bool GatewayCanParseSubject(string pem, out string subject, out string failureReason)
    {
        subject = null;
        failureReason = null;
        try
        {
            using X509Certificate2 netCert = X509Certificate2.CreateFromPem(pem);
            subject = netCert.Subject;
        }
        catch (Exception ex)
        {
            failureReason = ex.Message;
            return false;
        }

        return SubjectSurvivesGatewayRoundTrip(subject, out failureReason);
    }

    /// <summary>
    /// Returns whether a subject string as produced by <see cref="X509Certificate2.Subject"/> survives the first
    /// BouncyCastle parse the AnyCA Gateway performs on its search response. The gateway parses the subject with
    /// <c>new X509Name(true, PKIConstants.X509.OIDLookup, subject)</c>; this method runs that same call, with the
    /// same name table (Keyfactor.PKI's <c>OIDLookup</c>) on the same BouncyCastle build, so it accepts and rejects
    /// the same subjects at that step. Using the gateway's table matters: .NET writes state as <c>S=</c> (and
    /// given name as <c>G=</c>), which BouncyCastle's own default table rejects with "Unknown object id - S" but
    /// the gateway's table accepts. See <see cref="GatewayCanParseSubject"/>.
    /// </summary>
    /// <remarks>
    /// The gateway then re-serializes the parsed name and parses it a second time with an EJBCA-specific table that
    /// this plugin cannot reference. Subjects that survive the first parse but fail that second parse are not
    /// detected here.
    /// </remarks>
    /// <param name="dotNetSubject">The subject string in .NET's RFC 4514 form.</param>
    /// <param name="failureReason">The parse exception message when parsing fails; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if the subject parses; otherwise <see langword="false"/>.</returns>
    internal static bool SubjectSurvivesGatewayRoundTrip(string dotNetSubject, out string failureReason)
    {
        failureReason = null;
        try
        {
            _ = new Org.BouncyCastle.Asn1.X509.X509Name(true, Keyfactor.PKI.PKIConstants.X509.OIDLookup, dotNetSubject);
            return true;
        }
        catch (Exception ex)
        {
            failureReason = ex.Message;
            return false;
        }
    }
    /// <summary>
    /// Enrolls a certificate using a configured <see cref="ICreateCertificateRequestBuilder"/> and returns the result.
    /// </summary>
    /// <param name="createCertificateRequestBuilder">
    /// The <see cref="ICreateCertificateRequestBuilder"/> to use for the enrollment. Must be configured before calling this method.
    /// </param>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> to cancel the operation.
    /// </param>
    /// <returns>
    /// Returns a <see cref="Task"/> and task result as an <see cref="EnrollmentResult"/> containing the result of the enrollment.
    /// </returns>
    public async Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder createCertificateRequestBuilder, CancellationToken cancelToken)
    {
        try
        {
            _logger.MethodEntry();

            CreateCertificateRequest request = createCertificateRequestBuilder.Build(_locationId, _projectId, _caPool, _caId);

            if (request != null && _logger.IsEnabled(LogLevel.Trace))
            {
                _logger.LogTrace($"Request Json {RequestJsonForLog(request)}");
            }

            // Token only; retry and timeout stay the SDK defaults for CreateCertificate (see baseline 9.2).
            Certificate certificate = await _client.CreateCertificateAsync(request, CallSettings.FromCancellationToken(cancelToken));

            if (certificate != null && _logger.IsEnabled(LogLevel.Trace))
            {
                _logger.LogTrace($"Response Json {CertificateJsonForLog(certificate)}");
            }
            _logger.MethodExit();
            return new EnrollmentResult
            {
                CARequestID = certificate.CertificateName.CertificateId,
                Certificate = certificate.PemCertificate,
                Status = (int)GcpCertificateStatus.ToGateway(CertStatus.Issued),
                StatusMessage = $"Certificate with ID {certificate.CertificateName} has been issued",
            };
        }
        catch (RpcException rpcEx)
        {
            _logger.LogError(rpcEx, "RPC Exception while creating certificate.");
            return new EnrollmentResult
            {
                Status = (int)GcpCertificateStatus.ToGateway(CertStatus.Failed),
                StatusMessage = $"RPC Error: {rpcEx.Status.Detail}",
            };
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("Certificate enrollment operation was canceled.");
            return new EnrollmentResult
            {
                Status = (int)GcpCertificateStatus.Cancelled,
                StatusMessage = "Certificate enrollment was canceled.",
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error during certificate enrollment.");
            return new EnrollmentResult
            {
                Status = (int)GcpCertificateStatus.ToGateway(CertStatus.Failed),
                StatusMessage = $"Unexpected error: {ex.Message}",
            };
        }
    }

    /// <summary>
    /// Revokes a certificate with the specified <paramref name="certificateId"/> and <paramref name="reason"/>.
    /// </summary>
    /// <param name="certificateId">
    /// The Certificate ID of the certificate to revoke.
    /// </param>
    /// <param name="reason">
    /// The <see cref="RevocationReason"/> to revoke the certificate.
    /// </param>
    /// <returns></returns>
    public Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken)
    {
        _logger.MethodEntry();

        _logger.LogDebug($"Revoking certificate with ID {certificateId} for reason {reason.ToString()} {this.ToString()}");

        _logger.LogTrace($"Setting up {typeof(RevokeCertificateRequest).ToString()} with {this.ToString()} and [certificateId={certificateId}]");
        RevokeCertificateRequest request = new RevokeCertificateRequest
        {
            Name = new CertificateName(_projectId, _locationId, _caPool, certificateId).ToString(),
            Reason = reason,
        };
        _logger.MethodExit();
        // Token only; retry and timeout stay the SDK defaults for RevokeCertificate (see baseline 9.2).
        return _client.RevokeCertificateAsync(request, CallSettings.FromCancellationToken(cancelToken));
    }

    /// <summary>
    /// The request as JSON for a Trace line, with the CSR text (carried in <c>certificate.config.public_key.key</c>)
    /// replaced by the toolkit's fingerprint stand-in. The request itself is not changed.
    /// </summary>
    private static string RequestJsonForLog(CreateCertificateRequest request)
    {
        CreateCertificateRequest copy = request.Clone();
        Google.Cloud.Security.PrivateCA.V1.PublicKey publicKey = copy.Certificate?.Config?.PublicKey;
        string csrText = publicKey?.Key?.ToStringUtf8() ?? "";
        if (publicKey != null)
        {
            publicKey.Key = ByteString.Empty;
        }
        return $"{JsonConvert.SerializeObject(copy)} publicKey.key(csr)={Redactor.Csr(csrText)}";
    }

    /// <summary>
    /// The certificate as JSON for a Trace line. The PEM certificate is public and stays; any echoed CSR
    /// (<c>pem_csr</c>, <c>config.public_key.key</c>) is replaced by the toolkit's fingerprint stand-in.
    /// </summary>
    private static string CertificateJsonForLog(Certificate certificate)
    {
        Certificate copy = certificate.Clone();
        string csrText = copy.PemCsr ?? "";
        copy.PemCsr = "";
        Google.Cloud.Security.PrivateCA.V1.PublicKey publicKey = copy.Config?.PublicKey;
        string keyText = publicKey?.Key?.ToStringUtf8() ?? "";
        if (publicKey != null)
        {
            publicKey.Key = ByteString.Empty;
        }
        return $"{JsonConvert.SerializeObject(copy)} pem_csr={Redactor.Csr(csrText)} publicKey.key={Redactor.Csr(keyText)}";
    }

    /// <summary>
    /// Retrieves the templates available in a GCP CAS project/region. 
    /// </summary>
    /// <returns>
    /// A <see cref="List{T}"/> of <see cref="string"/> containing the available <see cref="Google.Cloud.Security.PrivateCA.V1.CertificateTemplateName"/>s.
    /// </returns>
    public async Task<List<string>> GetTemplates(CancellationToken cancelToken)
    {
        _logger.MethodEntry();

        _logger.LogDebug($"Getting Certificate Templates from GCP CA Service for Project: {_projectId}, Location: {_locationId}");
        LocationName location = new LocationName(_projectId, _locationId);
        List<string> templateStrings = new List<string>();

        // Same request the blocking ListCertificateTemplates(location) built: parent only, no page token, no page size.
        ListCertificateTemplatesRequest request = new ListCertificateTemplatesRequest
        {
            ParentAsLocationName = location,
        };
        PagedAsyncEnumerable<ListCertificateTemplatesResponse, CertificateTemplate> templates =
            _client.ListCertificateTemplatesAsync(request, CallSettings.FromCancellationToken(cancelToken));

        int pageNumber = 0;
        // By iterating over templates.AsRawResponses(),
        // API requests are made transparently, propagating the page token from one response to the next request
        // until all pages are fetched.
        await foreach (ListCertificateTemplatesResponse response in templates.AsRawResponses())
        {
            foreach (CertificateTemplate template in response.CertificateTemplates)
            {
                _logger.LogDebug($"Found Certificate Template: {template.Name}");
                templateStrings.Add(template.CertificateTemplateName.CertificateTemplateId);
            }
            _logger.LogTrace($"Next Page Token: {response.NextPageToken}");
            pageNumber++;
        }
        _logger.LogDebug($"Found {templateStrings.Count} Certificate Templates across {pageNumber} pages");

        _logger.LogDebug($"Adding the default certificate template called {GCPCASPluginConfig.NoTemplateName}");
        templateStrings.Add(GCPCASPluginConfig.NoTemplateName);

        return templateStrings;
    }
}
