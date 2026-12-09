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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.CAPlugin.Toolkit.Core;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.CAPlugin.Toolkit.Sync;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
// The toolkit's Pki package has a RevocationReason of its own (RFC 5280 codes); the plugin means Google's here.
using GoogleRevocationReason = Google.Cloud.Security.PrivateCA.V1.RevocationReason;
using ToolkitRevocationReason = Keyfactor.CAPlugin.Toolkit.Pki.RevocationReason;
using IRevocationReasonSupport = Keyfactor.CAPlugin.Toolkit.Pki.IRevocationReasonSupport;
using ToolkitKeyPolicy = Keyfactor.CAPlugin.Toolkit.Pki.KeyPolicy;
using ReasonMap = Keyfactor.CAPlugin.Toolkit.Pki.RevocationReasonMap<Google.Cloud.Security.PrivateCA.V1.RevocationReason>;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

/// <summary>
/// The GCP CAS plugin on the toolkit's <see cref="CAPluginBase{TConfig}"/>. Every operation is a base-class hook:
/// connection validation and ping (<see cref="ValidateAsync"/>, <see cref="PingAsync"/>), get single record, revoke,
/// synchronize, new enrollment, renew and reissue, the product list (<see cref="ListProductIdsAsync"/>) and product
/// validation (<see cref="ValidateProductAsync"/>). What stays as this class's own <c>IAnyCAPlugin</c> methods is
/// listed in the remarks.
/// </summary>
/// <remarks>
/// The base class implements every member of <see cref="IAnyCAPlugin"/> and none of them can be overridden. A method of
/// this class with the same name and signature hides the base class's (hence <c>new</c>), and naming
/// <see cref="IAnyCAPlugin"/> again in the class declaration makes the Gateway call the hiding method. That is used for
/// <c>Initialize</c> (it still throws <see cref="ArgumentException"/> for a refused configuration and builds the live client),
/// <c>GetSingleRecord</c>, <c>Synchronize</c> and <c>Enroll</c> (thin: the Gateway keeps receiving the certificate as PEM
/// text with headers, baseline Q22) and the two hand-written annotation methods (the toolkit cannot produce the
/// <c>Boolean</c> and <c>Secret</c> types the Gateway has always been shown, baseline section 2.5.1). The toolkit
/// documentation says nothing about hiding; it is how the compiler treats the types.
/// </remarks>
public class GCPCASCAPlugin : CAPluginBase<GCPCASConfig>, IAnyCAPlugin
{
    ILogger _logger = LogHandler.GetClassLogger<GCPCASCAPlugin>();
    IGCPCASClient Client { get; set; }
    /// <summary>The configuration <see cref="Client"/> was built for; a client built for another one is never used.</summary>
    private GCPCASConfig _clientConfig;
    private readonly object _clientLock = new object();
    private bool _gcpCasClientWasInjected = false;
    private Func<GCPCASConfig, IGCPCASClient> _clientFactory = config =>
        new GCPCASClient(config.LocationId, config.ProjectId, config.CAPool, config.CAId, config.ServiceAccountKey);

    public GCPCASCAPlugin()
    {
        // Explicit default constructor
    }

    public GCPCASCAPlugin(IGCPCASClient client)
    {
        Client = client;
        _gcpCasClientWasInjected = true;
    }

    /// <summary>
    /// Makes the client for a configuration (the live one at <see cref="Initialize"/>, a temporary one for each
    /// validation). Tests replace it. A client injected through the constructor is used instead and the factory is not called.
    /// </summary>
    internal Func<GCPCASConfig, IGCPCASClient> ClientFactory
    {
        get => _clientFactory;
        set => _clientFactory = value;
    }

    private IGCPCASClient CreateClient(GCPCASConfig config)
    {
        if (_gcpCasClientWasInjected && Client != null)
        {
            _logger.LogDebug("Not building a GCPCASClient - one was injected");
            return Client;
        }
        _logger.LogDebug("Creating new GCPCASClient instance.");
        return _clientFactory(config);
    }

    /// <summary>
    /// The live client for <paramref name="config"/>, the configuration the base class hands every hook: the one built for
    /// that configuration, or a new one built now and kept for the next call. So there is one gRPC client per
    /// configuration, not one per call; a client built for an earlier configuration is never used for a later one; and when
    /// building failed at <see cref="Initialize"/> (for example Application Default Credentials not yet available) the
    /// next operation tries again, and its failure is that operation's. An injected client is always used as it is.
    /// </summary>
    private IGCPCASClient LiveClient(GCPCASConfig config)
    {
        if (_gcpCasClientWasInjected)
        {
            return Client;
        }

        lock (_clientLock)
        {
            if (Client != null && ReferenceEquals(_clientConfig, config))
            {
                return Client;
            }

            IGCPCASClient client = CreateClient(config);
            Client = client;
            _clientConfig = config;
            return client;
        }
    }

    /// <summary>
    /// Initialize runs the base class's, which binds and logs the settings and keeps them for every hook; the plugin then
    /// builds the live client as it always has, and still throws <see cref="ArgumentException"/> for a configuration
    /// that is refused (the base class would only report it from each operation; tests pin the throw). A failure to build
    /// the client is thrown here as well, as it always was.
    /// </summary>
    public new void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
    {
        base.Initialize(configProvider, certificateDataReader);

        GCPCASConfig config = CurrentConfig;
        if (config == null)
        {
            throw new ArgumentException(string.Join(" ", ConfigurationErrors));
        }

        if (!config.Enabled)
        {
            _logger.LogWarning($"The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation and GCPCASClient creation...");
            return;
        }

        LiveClient(config);
    }

    /// <summary>
    /// Hand-written on purpose (M5 run 7, baseline 2.5.1). The base class's annotations differ in four fields the Gateway
    /// shows an operator and no setting attribute can remove them: <c>Enabled</c> would be type <c>Bool</c> (not
    /// <c>Boolean</c>) with the text <c>"true"</c> (not the bool <c>true</c>); <c>ServiceAccountKey</c> would be type
    /// <c>String</c> (not <c>Secret</c>), have no default (not <c>""</c>) and a longer description. <c>AnnotationType</c>
    /// accepts only String, Bool and Number and <c>AnnotationDefault</c> is text.
    /// </summary>
    public new Dictionary<string, PropertyConfigInfo> GetCAConnectorAnnotations() => GCPCASPluginConfig.GetPluginAnnotations();

    /// <summary>
    /// Hand-written on purpose (M5 run 7, baseline section 3). The base class builds these from <c>ProductConfigType</c>,
    /// and a product class also binds the parameters at enrollment and product validation, where a
    /// <c>CertificateLifetimeDays</c> that is not a whole number is refused (found by running) although the owner decided it
    /// keeps 365 days and warns. Its default would also be the text <c>"365"</c> where the Gateway has always had the number 365.
    /// </summary>
    public new Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations() => GCPCASPluginConfig.GetTemplateParameterAnnotations();

    /// <summary>
    /// The product (template) ids the Gateway is offered: what the client lists, in the API's order, for the project and
    /// location (not per pool or CA), with <c>Default</c> ("no template") appended last. The plugin has always built exactly
    /// this list; the base class now keeps it for <c>ProductIdsCacheTime</c> (the default, five minutes), checks every
    /// enrollment and product validation against it, and gives the Gateway the same list through <c>GetProductIds</c>.
    /// A template whose own id is <c>Default</c> is listed twice, as before (baseline D17).
    /// </summary>
    protected override async Task<IReadOnlyList<string>> ListProductIdsAsync(GCPCASConfig config, CancellationToken ct)
    {
        // The XML says this is called only while the plugin is configured and enabled; product validation calls it for a
        // disabled CA as well (found by running), and a disabled CA has no client and may have no usable settings. Null
        // means "use ProductIds", which is empty.
        if (!config.Enabled)
        {
            return null;
        }

        return await LiveClient(config).GetTemplates(ct);
    }

    /// <summary>
    /// Health check. The base class binds nothing here (it uses the settings bound at Initialize), skips the call while
    /// the CA is disabled, starts the flow and turns a failure into the exception the Gateway sees. The check itself is
    /// the one the plugin has always made, through the client built at Initialize (one gRPC client per
    /// configuration, not one per ping).
    /// </summary>
    protected override async Task PingAsync(GCPCASConfig config, CancellationToken ct)
    {
        await LiveClient(config).ValidateConnection(ct);
    }

    /// <summary>
    /// Connection validation. <paramref name="config"/> is the candidate the operator is saving or testing; it is bound
    /// by the base class and is never stored. A temporary client is built from it, so a failed validation leaves the
    /// live client and settings (the ones <see cref="Initialize"/> made) as they were (baseline 12 S2).
    /// </summary>
    protected override async Task ValidateAsync(GCPCASConfig config, CancellationToken ct)
    {
        await CreateClient(config).ValidateConnection(ct);
    }

    /// <summary>
    /// Get single record. The base class checks the plugin is enabled and configured, starts the flow and passes the
    /// Gateway's id on as it is. The one call to GCP is the one the plugin has always made (<c>GetCertificate</c> by the
    /// stored id), through the client built at <see cref="Initialize"/>. A GCP failure (not found, permission, ...)
    /// propagates untouched; the toolkit's "unknown record is null" rule is not applied here (baseline 6.8, section 14).
    /// </summary>
    protected override async Task<CaCertificateRecord> GetRecordAsync(GCPCASConfig config, string id, CancellationToken ct)
    {
        AnyCAPluginCertificate found = await LiveClient(config).DownloadCertificate(id, ct);
        _pemOfThisCall.Value?.Remember(found.Certificate);
        return RecordFrom(found);
    }

    /// <summary>Carries the certificate text GCP sent from <see cref="GetRecordAsync"/> to <see cref="GetSingleRecord"/>.</summary>
    private sealed class PemHolder
    {
        public bool Seen;
        public string Pem;
        /// <summary>What the Gateway passed to <c>Enroll</c>, for the enrollment hooks (the context's copy is normalized, see <see cref="EnrollLikeBeforeAsync"/>).</summary>
        public EnrollmentProductInfo ProductInfo;
        /// <summary>Set by <see cref="Enroll"/>: the toolkit's record check is then the check of a certificate just issued.</summary>
        public bool Enrolling;
        /// <summary>Set by <see cref="GetSingleRecord"/>: the toolkit's record check is then the check of one record the Gateway asked for.</summary>
        public bool GettingRecord;
        public void Remember(string pem) { Seen = true; Pem = pem; }
    }

    private readonly AsyncLocal<PemHolder> _pemOfThisCall = new AsyncLocal<PemHolder>();

    /// <summary>
    /// What the Gateway calls. The base class does everything (enabled and configured checks, flow, the hook), but it
    /// hands the Gateway the certificate as base64 DER without PEM headers, and the owner decided (baseline Q22) that the
    /// Gateway keeps receiving the PEM with headers exactly as GCP sent it. The toolkit documents no switch for that, so
    /// this method puts back the text the hook read. Nothing else is changed. Delete it when the owner accepts the toolkit's form.
    /// </summary>
    public new async Task<AnyCAPluginCertificate> GetSingleRecord(string caRequestID)
    {
        var holder = new PemHolder { GettingRecord = true };
        _pemOfThisCall.Value = holder;
        try
        {
            AnyCAPluginCertificate result = await base.GetSingleRecord(caRequestID);
            if (result != null && holder.Seen)
            {
                result.Certificate = holder.Pem;
            }
            return result;
        }
        finally
        {
            _pemOfThisCall.Value = null;
        }
    }

    /// <summary>
    /// The toolkit record for what the client read from GCP. Every value the Gateway has always received is carried
    /// as is: the id, the PEM text with headers, the product id, the revocation time and GCP's own reason number, and
    /// the status number (40 or 50) through <c>GatewayStatusCode</c>.
    /// </summary>
    private static CaCertificateRecord RecordFrom(AnyCAPluginCertificate found)
    {
        CertStatus state = found.Status == (int)EndEntityStatus.REVOKED ? CertStatus.Revoked : CertStatus.Issued;
        return new CaCertificateRecord
        {
            CaRequestId = found.CARequestID,
            Certificate = found.Certificate,
            Status = state,
            GatewayStatusCode = found.Status,
            ProductId = found.ProductID,
            RevocationDate = found.RevocationDate,
            RevocationReason = found.RevocationReason,
        };
    }

    /// <summary>
    /// Product validation, when the Gateway saves a template. It does what <c>ValidateProductInfo</c> always did: it runs
    /// the product through the request builder, which reads <c>CertificateLifetimeDays</c> and the <c>ExtensionData-*</c>
    /// parameters, and refuses nothing (a lifetime that is not a whole number keeps 365 days, a bad extension is logged and
    /// left out; Decided, section 14). Whether the product id is one the CA offers is checked by the base class before this runs.
    /// </summary>
    protected override Task ValidateProductAsync(string productId, IReadOnlyDictionary<string, string> parameters, CancellationToken ct)
    {
        new CreateCertificateRequestBuilder().WithEnrollmentProductInfo(new EnrollmentProductInfo
        {
            ProductID = productId,
            ProductParameters = parameters == null ? null : new Dictionary<string, string>(parameters),
        });
        return Task.CompletedTask;
    }

    /// <summary>
    /// Synchronization. The base class's <c>Synchronize</c> checks the plugin is configured and enabled, starts the flow, and
    /// feeds the Gateway's buffer from this sequence through the toolkit's sync engine (bounded buffering, the buffer
    /// completed whatever happens). The request to GCP is the one the plugin has always made: the pool, filtered by
    /// <c>update_time</c> only when the toolkit gives a <see cref="SyncContext.Since"/>, and the client-side filter by issuing CA.
    /// </summary>
    protected override async IAsyncEnumerable<CaCertificateRecord> ListCertificatesAsync(GCPCASConfig config, SyncContext context, [EnumeratorCancellation] CancellationToken ct)
    {
        IGCPCASClient client = LiveClient(config);
        DateTime? since = context.Since?.UtcDateTime;
        await foreach (ListedCertificate listed in client.ListForToolkitSync(since, ct))
        {
            CaCertificateRecord record = RecordFrom(listed.Certificate);
            if (listed.IssuerCaId != null)
            {
                _issuingCa.AddOrUpdate(record, listed.IssuerCaId);
            }
            yield return record;
        }
    }

    // The issuing CA of each listed record, for SyncScopeOf. Weak, so a record the sync engine is done with is not kept.
    private readonly ConditionalWeakTable<CaCertificateRecord, string> _issuingCa = new ConditionalWeakTable<CaCertificateRecord, string>();

    /// <summary>
    /// The toolkit's end-of-sync summary counts each issuing CA separately ("By scope: ca-1 emitted=... skipped=..."), so a CA
    /// that returned nothing (for example one the service account cannot reach) shows up as missing from the line.
    /// </summary>
    protected override string SyncScopeOf(CaCertificateRecord record) =>
        _issuingCa.TryGetValue(record, out string caId) ? caId : null;

    /// <summary>The counts of one synchronization for the <c>[SYNC-DIAG] Handed</c> line, which the client logged before the toolkit took over the subject guard.</summary>
    private sealed class SyncRun
    {
        public int Handed;
        public int Skipped;
    }

    private readonly AsyncLocal<SyncRun> _syncRun = new AsyncLocal<SyncRun>();

    /// <summary>
    /// The plugin's subject guard, run by the toolkit for every record it is about to give the Gateway: in synchronization, in
    /// get-record and on a certificate just issued. The decision is the one the client's guard has always made (the same
    /// <see cref="GCPCASClient.GatewayCanParseSubject"/>), and in synchronization the same <c>[SYNC-SKIP]</c> Error line is logged,
    /// byte for byte. Because the toolkit makes the call, the record is also counted and named in its end-of-sync summary
    /// (skip reason <c>gateway-incompatible</c>). The toolkit's own check (<c>SubjectSkipPattern</c>) runs after it.
    /// </summary>
    /// <remarks>
    /// Text that is not a readable certificate is refused in synchronization, as before. In get-record and enrollment it is left
    /// to the base class, which refuses it as it did before this check existed; toolkit 0.1.0-preview.19 does that itself for
    /// enrollment.
    /// </remarks>
    protected override RecordRejection CheckRecordForGateway(GCPCASConfig config, CaCertificateRecord record)
    {
        PemHolder holder = _pemOfThisCall.Value;
        bool enrolling = holder?.Enrolling == true;
        bool gettingRecord = holder?.GettingRecord == true;
        bool syncing = !enrolling && !gettingRecord;

        if (!GCPCASClient.GatewayCanParseSubject(record.Certificate, out string subject, out string reason))
        {
            if (subject == null && !syncing)
            {
                return null;
            }
            if (syncing)
            {
                _logger.LogError($"[SYNC-SKIP] Skipping certificate {record.CaRequestId} - its subject would fail the AnyCA Gateway X509Name parse and abort the sync. Subject='{subject}', reason: {reason}");
                if (_syncRun.Value != null) Interlocked.Increment(ref _syncRun.Value.Skipped);
            }
            else if (gettingRecord)
            {
                _logger.LogError($"[SYNC-SKIP] Refusing to return certificate {record.CaRequestId} - its subject would fail the AnyCA Gateway X509Name parse. Subject='{subject}', reason: {reason}");
            }
            return new RecordRejection(SkipReason.GatewayIncompatible,
                subject == null ? $"the certificate could not be read: {reason}" : $"subject '{subject}' cannot be read by the Gateway: {reason}");
        }

        RecordRejection rejection = base.CheckRecordForGateway(config, record);
        if (rejection != null && syncing && _syncRun.Value != null)
        {
            Interlocked.Increment(ref _syncRun.Value.Skipped);
        }
        return rejection;
    }

    /// <summary>
    /// The toolkit's check of a subject before GCP is asked for a certificate, made on the subject in the form a certificate
    /// would carry it. The plugin builds the subject it sends GCP with its own parser (<see cref="SubjectParser"/>), which
    /// accepts text .NET cannot read ("CN=a,,O=b", "PC=..."); that text is not checked (check-issued covers what GCP issues).
    /// Text .NET can read is checked after a round trip through DER, because .NET echoes the input as the name's text
    /// ("CN=a;O=b" stays "CN=a;O=b", which the Gateway's parser refuses, while the certificate carries "CN=a, O=b").
    /// Toolkit 0.1.0-preview.18 checks the text as given and would refuse requests that have always been issued; remove this
    /// override once the toolkit does the same itself.
    /// </summary>
    protected override RecordRejection CheckSubjectForGateway(GCPCASConfig config, string dotNetSubject)
    {
        string asCertificateCarriesIt;
        try
        {
            asCertificateCarriesIt = new X500DistinguishedName(new X500DistinguishedName(dotNetSubject).RawData).Name;
        }
        catch (CryptographicException)
        {
            return null;
        }
        return base.CheckSubjectForGateway(config, asCertificateCarriesIt);
    }

    /// <summary>
    /// What the Gateway calls. The base class does everything (enabled and configured checks, the flow, the sync engine with
    /// its bounded buffering, completing the buffer whatever happens), but its own <c>Synchronize</c> would hand the Gateway
    /// each certificate as base64 DER without PEM headers, and the owner decided (baseline Q22) that the Gateway keeps
    /// receiving the PEM with headers exactly as GCP sent it. The toolkit has no switch for that, so this method does what
    /// the base class's does, with the two members the toolkit documents for it (<see cref="SyncBuffer.ProduceAsync{T}(BlockingCollection{T}, Func{Action{T}, Task}, CancellationToken)"/>
    /// and <c>SynchronizeCoreAsync</c>), and builds each <see cref="AnyCAPluginCertificate"/> itself, with the certificate
    /// text the hook read. Delete it when the owner accepts the toolkit's form.
    /// </summary>
    /// <remarks>
    /// <paramref name="lastSync"/> goes to the toolkit converted with <see cref="DateTime.ToUniversalTime"/>, which is what
    /// the old client did to it before building the filter: the toolkit itself reads a <see cref="DateTimeKind.Unspecified"/>
    /// time as UTC, the old code read it as local time.
    /// </remarks>
    public new async Task Synchronize(BlockingCollection<AnyCAPluginCertificate> blockingBuffer, DateTime? lastSync, bool fullSync, CancellationToken cancelToken)
    {
        if (blockingBuffer == null)
        {
            throw new ArgumentNullException(nameof(blockingBuffer), "blockingBuffer cannot be null in Synchronize");
        }

        DateTimeOffset? since = lastSync.HasValue ? new DateTimeOffset(lastSync.Value.ToUniversalTime()) : null;
        var run = new SyncRun();
        _syncRun.Value = run;
        try
        {
            await SyncBuffer.ProduceAsync(
                blockingBuffer,
                add => SynchronizeCoreAsync(record => { add(ForGateway(record)); Interlocked.Increment(ref run.Handed); }, since, fullSync, cancelToken),
                cancelToken);
        }
        finally
        {
            _syncRun.Value = null;
            // The line the client logged when it ran the guard itself; the text is unchanged.
            _logger.LogInformation($"[SYNC-DIAG] Handed {run.Handed} certificate(s) to the AnyCA Gateway buffer; skipped {run.Skipped} certificate(s) with subjects the gateway cannot parse. Review the per-record [SYNC-DIAG]/[SYNC-SKIP] lines above for details.");
        }
    }

    /// <summary>The Gateway's certificate for a record: the values <see cref="RecordFrom"/> put in, as the old code gave them.</summary>
    private static AnyCAPluginCertificate ForGateway(CaCertificateRecord record) => new AnyCAPluginCertificate
    {
        CARequestID = record.CaRequestId.ToString(),
        Certificate = record.Certificate,
        Status = record.GatewayStatusCode ?? (int)GcpCertificateStatus.ToGateway(record.Status),
        ProductID = record.ProductId,
        RevocationDate = record.RevocationDate?.UtcDateTime,
        RevocationReason = record.RevocationReason,
    };

    /// <summary>
    /// What the plugin can do. Renew and reissue are on because both are the new-enrollment code (Decided, Q6, 2026-12-03):
    /// the toolkit refuses a request for an operation the plugin does not offer, and the Gateway has always had these
    /// answered by a new certificate. Nothing here makes GCP renew a certificate: there is no prior-serial logic.
    /// </summary>
    public override PluginCapabilities Capabilities => base.Capabilities | PluginCapabilities.Renew | PluginCapabilities.Reissue;

    /// <summary>
    /// Added to the base class's <c>Plugin build:</c> line (logged at the first Initialize and at the start of every
    /// sync): the BouncyCastle and Keyfactor.PKI builds the sync subject guard parses with, since the guard only matches
    /// the Gateway when both are the Gateway's own builds. BouncyCastle 2.6.2 keeps assembly version 2.0.0.0, so the
    /// line's file version is the one to read.
    /// </summary>
    protected override IEnumerable<System.Reflection.Assembly> DiagnosticAssemblies => new[]
    {
        typeof(Org.BouncyCastle.Asn1.X509.X509Name).Assembly,
        typeof(Keyfactor.PKI.PKIConstants).Assembly,
    };

    /// <summary>Which name table the subject guard uses, so a log shows whether a build has the 1.3.6 / #36 fix.</summary>
    protected override IEnumerable<KeyValuePair<string, string>> DiagnosticFacts(GCPCASConfig config) => new[]
    {
        new KeyValuePair<string, string>("SubjectGuard", "BouncyCastle X509Name with Keyfactor.PKI OIDLookup (gateway name table)"),
        new KeyValuePair<string, string>("SubjectSkipPattern", string.IsNullOrWhiteSpace(config?.SubjectSkipPattern) ? "(off)" : config.SubjectSkipPattern),
    };

    /// <summary>The old code applied no rule to a key before the CA was called (the CSR was never parsed), so none is applied now.</summary>
    protected override ToolkitKeyPolicy KeyPolicy => new ToolkitKeyPolicy();

    /// <summary>
    /// The result message stays what it has always been ("Certificate with ID ... has been issued", "RPC Error: ...",
    /// "Unexpected error: ...", "Certificate enrollment was canceled."), so the toolkit's bracketed summary is not
    /// appended (Decided 2026-12-03).
    /// </summary>
    protected override bool AppendEnrollSummary => false;

    /// <summary>A new certificate: the old <c>Enroll</c>, builder and client call unchanged (baseline 6.5).</summary>
    protected override Task<EnrollOutcome> EnrollNewAsync(EnrollContext<GCPCASConfig> ctx, CancellationToken ct) => EnrollLikeBeforeAsync(ctx, ct);

    /// <summary>
    /// Renew: a new certificate, the previous one left valid (Decided, Q6). The Gateway gets exactly what a new
    /// enrollment gives. The previous certificate's serial (<c>PriorCertSN</c>, in the product parameters) is not read.
    /// </summary>
    protected override Task<EnrollOutcome> RenewAsync(EnrollContext<GCPCASConfig> ctx, CancellationToken ct) => EnrollLikeBeforeAsync(ctx, ct);

    /// <summary>Reissue: the same as <see cref="RenewAsync"/> (Decided, Q6).</summary>
    protected override Task<EnrollOutcome> ReissueAsync(EnrollContext<GCPCASConfig> ctx, CancellationToken ct) => EnrollLikeBeforeAsync(ctx, ct);

    /// <summary>
    /// Every enrollment kind. The builder gets what the old <c>Enroll</c> was given: the CSR text exactly as the Gateway
    /// sent it, the subject text, the SAN dictionary as sent, the product id and the product parameters. The client call
    /// and the failure texts are the old ones: the client turns every GCP failure into the old FAILED or CANCELLED
    /// result, which is passed on here as an outcome with the same status number and message.
    /// </summary>
    private async Task<EnrollOutcome> EnrollLikeBeforeAsync(EnrollContext<GCPCASConfig> ctx, CancellationToken ct)
    {
        IGCPCASClient client = LiveClient(ctx.Config);

        // The product (template) as the Gateway passed it to Enroll, when it is known: the context's copy of the parameters is
        // case-insensitive and leaves out parameters whose value is null, which the old code saw (a null
        // CertificateLifetimeDays gave 0 days, and is now warned about). Without it, the context's copy is used.
        EnrollmentProductInfo productInfo = _pemOfThisCall.Value?.ProductInfo
            ?? new EnrollmentProductInfo
            {
                ProductID = ctx.ProductId,
                ProductParameters = ctx.ProductParameters == null ? null : new Dictionary<string, string>(ctx.ProductParameters),
            };
        Dictionary<string, string[]> san = ctx.San == null ? null : new Dictionary<string, string[]>(ctx.San);

        var builder = new CreateCertificateRequestBuilder();
        builder.WithCsr(ctx.CsrText)
            .WithSubject(ctx.Subject)
            .WithSans(san)
            .WithEnrollmentProductInfo(productInfo);

        // IAnyCAPlugin gives Enroll no token; the one the base class passes is what the client uses (baseline D5).
        EnrollmentResult result = await client.Enroll(builder, ct);

        int status = result.Status;
        if (status == (int)GcpCertificateStatus.ToGateway(CertStatus.Issued))
        {
            _pemOfThisCall.Value?.Remember(result.Certificate);
            string message = result.StatusMessage;
            if (!string.IsNullOrEmpty(builder.LifetimeWarning))
            {
                message = $"{message}. {builder.LifetimeWarning}";
            }
            return new EnrollOutcome
            {
                Status = CertStatus.Issued,
                GatewayStatusCode = status,
                CaRequestId = result.CARequestID,
                Certificate = result.Certificate,
                Message = message,
            };
        }

        // FAILED (11) and CANCELLED (100). CertStatus has no cancelled state, so the number is carried as given.
        return new EnrollOutcome
        {
            Status = CertStatus.Failed,
            GatewayStatusCode = status,
            Message = result.StatusMessage,
        };
    }

    /// <summary>
    /// What the Gateway calls for every enrollment. The base class does the work (configured and enabled checks, CSR
    /// reading, the flow, the kind, the hooks above), but it hands the Gateway the issued certificate as base64 DER without
    /// PEM headers, and the owner decided (baseline Q22) that the Gateway keeps receiving the PEM text exactly as GCP sent
    /// it. The toolkit documents no switch, so this method puts back the text the hook read, as <see cref="GetSingleRecord"/>
    /// does. It also keeps the old refusal of a request format other than PKCS10 (an <see cref="Exception"/> from the
    /// plugin, before any call), because the base class does not look at the format. Delete it when the owner accepts the
    /// toolkit's form.
    /// </summary>
    public new async Task<EnrollmentResult> Enroll(string csr, string subject, Dictionary<string, string[]> san, EnrollmentProductInfo productInfo, RequestFormat requestFormat, EnrollmentType enrollmentType)
    {
        new CreateCertificateRequestBuilder().WithRequestFormat(requestFormat);

        var holder = new PemHolder { ProductInfo = productInfo, Enrolling = true };
        _pemOfThisCall.Value = holder;
        try
        {
            EnrollmentResult result = await base.Enroll(csr, subject, san, productInfo, requestFormat, enrollmentType);
            if (result != null && holder.Seen)
            {
                result.Certificate = holder.Pem;
            }
            return result;
        }
        finally
        {
            _pemOfThisCall.Value = null;
        }
    }

    /// <summary>
    /// The reasons the plugin sends to GCP: the Gateway's number 0 to 8 becomes the GCP enum member with the same number,
    /// as the old cast did (baseline section 8; 7 and 8 therefore mean GCP's PrivilegeWithdrawn and
    /// AttributeAuthorityCompromise, not their RFC 5280 meaning). There is no fallback, so a number above 8 is refused by the
    /// toolkit before any call to GCP (Proposed, section 14).
    /// </summary>
    private static readonly ReasonMap GcpReasons = BuildReasonMap();

    private static ReasonMap BuildReasonMap()
    {
        var map = new ReasonMap();
        for (int number = 0; number <= 8; number++)
        {
            map.Map((ToolkitRevocationReason)number, (GoogleRevocationReason)number);
        }
        return map;
    }

    /// <inheritdoc />
    protected override IRevocationReasonSupport RevocationReasons => GcpReasons;

    /// <summary>The old code read nothing before a revoke and nothing after it, so the base class's read is off (baseline 6.9).</summary>
    protected override bool GuardRevocations => false;

    /// <summary>
    /// Revoke. The base class checks the plugin is configured and enabled, refuses a reason with no mapping, writes the
    /// flow and the audit lines, and gives the Gateway 50 (REVOKED) when this returns. The one call to GCP is the one the
    /// plugin has always made: <c>RevokeCertificate</c> by the stored id and the mapped reason. <paramref name="hexSerial"/>
    /// is not used, as before (baseline D20).
    /// </summary>
    protected override async Task RevokeAsync(GCPCASConfig config, string id, string hexSerial, int reason, CancellationToken ct)
    {
        await LiveClient(config).RevokeCertificate(id, GcpReasons.Resolve(reason), ct);
    }
}
