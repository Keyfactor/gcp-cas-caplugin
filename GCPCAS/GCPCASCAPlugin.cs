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
    /// Get single record is not moved yet (a later M5 run): the Gateway reaches <see cref="GetSingleRecord"/> below, not
    /// this hook. It is abstract in the base class, so it must exist; it refuses rather than guess a second behaviour.
    /// </summary>
    protected override Task<CaCertificateRecord> GetRecordAsync(GCPCASConfig config, string id, CancellationToken ct)
        => throw new NotSupportedException("GetRecordAsync is not in use yet: get single record still runs in GCPCASCAPlugin.GetSingleRecord (stage M5, a later run).");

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

    public new async Task<AnyCAPluginCertificate> GetSingleRecord(string caRequestID)
    {
        _logger.MethodEntry();
        using var flow = FlowLogger.Begin(_logger, $"GetSingleRecord({caRequestID ?? "null"})");
        AnyCAPluginCertificate result = null;
        await flow.StepAsync("DownloadCertificate", async () =>
        {
            // IAnyCAPlugin gives GetSingleRecord no token; the toolkit base class supplies one in stage M5.
            result = await Client.DownloadCertificate(caRequestID, CancellationToken.None);
        }, $"caRequestID={caRequestID ?? "(null)"}");
        _logger.MethodExit();
        return result;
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

    public new async Task<int> Revoke(string caRequestID, string hexSerialNumber, uint revocationReason)
    {
        _logger.MethodEntry();
        _logger.LogDebug($"Revoking certificate withKeyfactor.PKI.Enums.EJBCA.EndEntityStatus request ID: {caRequestID}");

        // Google.Cloud.Security.PrivateCA.V1.RevocationReason has the same mapping as 
        // Keyfactor.PKI.Enums.EJBCA.EndEntityStatus
        // IAnyCAPlugin gives Revoke no token; the toolkit base class supplies one in stage M5.
        await Client.RevokeCertificate(caRequestID, (GoogleRevocationReason)revocationReason, CancellationToken.None);
        _logger.MethodExit();
        return (int)GcpCertificateStatus.ToGateway(CertStatus.Revoked);
    }

}
