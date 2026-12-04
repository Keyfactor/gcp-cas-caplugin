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
using System.Threading;
using System.Threading.Tasks;
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.CAPlugin.Toolkit.Logging;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
// The toolkit's Pki package has a RevocationReason of its own (RFC 5280 codes); the plugin means Google's here.
using GoogleRevocationReason = Google.Cloud.Security.PrivateCA.V1.RevocationReason;
using ToolkitRevocationReason = Keyfactor.CAPlugin.Toolkit.Pki.RevocationReason;
using IRevocationReasonSupport = Keyfactor.CAPlugin.Toolkit.Pki.IRevocationReasonSupport;
using ReasonMap = Keyfactor.CAPlugin.Toolkit.Pki.RevocationReasonMap<Google.Cloud.Security.PrivateCA.V1.RevocationReason>;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

/// <summary>
/// The GCP CAS plugin on the toolkit's <see cref="CAPluginBase{TConfig}"/>. Stage M5 moves one operation at a time:
/// connection validation and ping are base-class hooks (<see cref="ValidateAsync"/>, <see cref="PingAsync"/>); the
/// operations not yet moved are still this class's own <c>IAnyCAPlugin</c> methods.
/// </summary>
/// <remarks>
/// The base class implements every member of <see cref="IAnyCAPlugin"/> and none of them can be overridden. A method of
/// this class with the same name and signature hides the base class's (hence <c>new</c>), and naming
/// <see cref="IAnyCAPlugin"/> again in the class declaration makes the Gateway call the hiding method. That is how the
/// operations not yet moved keep working. The toolkit documentation says nothing about this; it is how the compiler
/// treats the types.
/// </remarks>
public class GCPCASCAPlugin : CAPluginBase<GCPCASConfig>, IAnyCAPlugin
{
    ILogger _logger = LogHandler.GetClassLogger<GCPCASCAPlugin>();
    IGCPCASClient Client { get; set; }
    private bool _gcpCasClientWasInjected = false;
    private Func<GCPCASConfig, IGCPCASClient> _clientFactory = config =>
        new GCPCASClient(config.LocationId, config.ProjectId, config.CAPool, config.CAId, config.ServiceAccountKey);

    public GCPCASCAPlugin()
    {
        // Explicit default constructor
    }

    public GCPCASCAPlugin(IGCPCASClient client)
    {
        _logger.MethodEntry();
        Client = client;
        _gcpCasClientWasInjected = true;
        _logger.MethodExit();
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
    /// Initialize is not moved yet (a later M5 run). It runs the base class's, which binds and logs the settings and
    /// keeps them for <see cref="PingAsync"/>; the plugin then builds the one live client as it always has, and still
    /// throws <see cref="ArgumentException"/> for a configuration that is refused.
    /// </summary>
    public new void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
    {
        _logger.MethodEntry();
        base.Initialize(configProvider, certificateDataReader);

        GCPCASConfig config = CurrentConfig;
        if (config == null)
        {
            throw new ArgumentException(string.Join(" ", ConfigurationErrors));
        }

        _logger.LogTrace($"Initialize - bound configuration: {Redactor.LogSafe(config)}");

        if (!config.Enabled)
        {
            _logger.LogWarning($"The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation and GCPCASClient creation...");
            _logger.MethodExit();
            return;
        }

        Client = CreateClient(config);
        Client.Enable();
        _logger.MethodExit();
    }

    public new Dictionary<string, PropertyConfigInfo> GetCAConnectorAnnotations()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        return GCPCASPluginConfig.GetPluginAnnotations();
    }

    public new Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        return GCPCASPluginConfig.GetTemplateParameterAnnotations();
    }

    public new List<string> GetProductIds()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        // IAnyCAPlugin 3.0.0 declares GetProductIds as synchronous and gives no CancellationToken, so this one wait stays
        // at the plugin boundary (baseline 9.5); the toolkit base class replaces it in stage M5. GetAwaiter().GetResult()
        // rather than .Result so a failure surfaces as the RpcException it always was, not wrapped in AggregateException.
        return Client.GetTemplates(CancellationToken.None).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Health check. The base class binds nothing here (it uses the settings bound at Initialize), skips the call while
    /// the CA is disabled, starts the flow and turns a failure into the exception the Gateway sees. The check itself is
    /// the one the plugin has always made, through the client built at Initialize (one gRPC client per
    /// configuration, not one per ping).
    /// </summary>
    protected override async Task PingAsync(GCPCASConfig config, CancellationToken ct)
    {
        IGCPCASClient client = Client ?? CreateClient(config);
        await client.ValidateConnection(ct);
    }

    /// <summary>
    /// Connection validation. <paramref name="config"/> is the candidate the operator is saving or testing; it is bound
    /// by the base class and is never stored. A temporary client is built from it, so a failed validation leaves the
    /// live client and settings (the ones <see cref="Initialize"/> made) as they were (baseline 12 S2).
    /// </summary>
    protected override async Task ValidateAsync(GCPCASConfig config, CancellationToken ct)
    {
        IGCPCASClient client = CreateClient(config);
        await client.Enable();
        await client.ValidateConnection(ct);
    }

    /// <summary>
    /// Get single record. The base class checks the plugin is enabled and configured, starts the flow and passes the
    /// Gateway's id on as it is. The one call to GCP is the one the plugin has always made (<c>GetCertificate</c> by the
    /// stored id), through the client built at <see cref="Initialize"/>. A GCP failure (not found, permission, ...)
    /// propagates untouched; the toolkit's "unknown record is null" rule is not applied here (baseline 6.8, section 14).
    /// </summary>
    protected override async Task<CaCertificateRecord> GetRecordAsync(GCPCASConfig config, string id, CancellationToken ct)
    {
        IGCPCASClient client = Client ?? CreateClient(config);
        AnyCAPluginCertificate found = await client.DownloadCertificate(id, ct);
        _pemOfThisCall.Value?.Remember(found.Certificate);
        return RecordFrom(found);
    }

    /// <summary>Carries the certificate text GCP sent from <see cref="GetRecordAsync"/> to <see cref="GetSingleRecord"/>.</summary>
    private sealed class PemHolder
    {
        public bool Seen;
        public string Pem;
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
        var holder = new PemHolder();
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

    public new Task ValidateProductInfo(EnrollmentProductInfo productInfo, Dictionary<string, object> connectionInfo)
    {
        _logger.MethodEntry();
        // WithEnrollmentProductInfo() validates that the custom parameters in EnrollmentProductInfo are valid
        new CreateCertificateRequestBuilder().WithEnrollmentProductInfo(productInfo);
        // If this method doesn't throw, the product info is valid
        return Task.CompletedTask;
    }

    public new async Task Synchronize(BlockingCollection<AnyCAPluginCertificate> blockingBuffer, DateTime? lastSync, bool fullSync, CancellationToken cancelToken)
    {
        _logger.MethodEntry();
        string syncType = fullSync ? "Full" : "Incremental";
        using var flow = FlowLogger.Begin(_logger, $"Synchronize-{syncType}");
        _logger.LogTrace($"Synchronize called. fullSync={fullSync}, lastSync={lastSync?.ToString("o") ?? "(null)"}, blockingBuffer is {(blockingBuffer == null ? "NULL" : "present")}");

        if (blockingBuffer == null)
        {
            flow.FailStep("ValidateBuffer", "blockingBuffer is null");
            throw new ArgumentNullException(nameof(blockingBuffer), "blockingBuffer cannot be null in Synchronize");
        }

        if (fullSync && lastSync != null)
        {
            _logger.LogInformation("Performing a full CA synchronization");
            lastSync = null;
            flow.Step("DetermineFilter", "Full sync - clearing date filter");
        }
        else
        {
            _logger.LogInformation($"Performing an incremental CA synchronization - downloading certificates issued after {lastSync}");
            flow.Step("DetermineFilter", $"Incremental - issuedAfter={lastSync?.ToString("o") ?? "(null)"}");
        }

        int certificates = 0;
        try
        {
            await flow.StepAsync("DownloadAllIssuedCertificates", async () =>
            {
                certificates = await Client.DownloadAllIssuedCertificates(blockingBuffer, cancelToken, lastSync);
            }, $"buffered count after download");
            flow.Step("Synchronized", $"{certificates} certificate(s)");
            _logger.LogDebug($"Synchronized {certificates} certificates");
        }
        catch (OperationCanceledException)
        {
            flow.FailStep("Cancelled", "operation was cancelled");
            throw;
        }
        catch (Exception e)
        {
            flow.FailStep("SyncError", e.Message);
            _logger.LogError($"GCP CAS Synchronize task failed: {e.Message}");
            throw;
        }
        _logger.MethodExit();
    }

    public new async Task<EnrollmentResult> Enroll(string csr, string subject, Dictionary<string, string[]> san, EnrollmentProductInfo productInfo, RequestFormat requestFormat, EnrollmentType enrollmentType)
    {
        _logger.MethodEntry();
        using var flow = FlowLogger.Begin(_logger, $"Enroll-{enrollmentType}");
        ICreateCertificateRequestBuilder ccrBuilder = null;
        flow.Step("BuildRequest", () =>
        {
            ccrBuilder = new CreateCertificateRequestBuilder()
                .WithCsr(csr)
                .WithSubject(subject)
                .WithSans(san)
                .WithEnrollmentProductInfo(productInfo)
                .WithRequestFormat(requestFormat)
                .WithEnrollmentType(enrollmentType);
        }, $"subject='{subject}', sanCount={(san?.Count ?? 0)}");

        EnrollmentResult result = null;
        await flow.StepAsync("Enroll", async () =>
        {
            // IAnyCAPlugin gives Enroll no token (baseline D5); the toolkit base class supplies one in stage M5.
            result = await Client.Enroll(ccrBuilder, CancellationToken.None);
        }, $"status after enroll");
        _logger.MethodExit();
        return result;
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
        IGCPCASClient client = Client ?? CreateClient(config);
        await client.RevokeCertificate(id, GcpReasons.Resolve(reason), ct);
    }
}
