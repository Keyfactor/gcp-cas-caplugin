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
using Keyfactor.CAPlugin.Toolkit.Logging;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

public class GCPCASCAPlugin : IAnyCAPlugin
{
    ILogger _logger = LogHandler.GetClassLogger<GCPCASCAPlugin>();
    ICertificateDataReader _certificateDataReader;
    IGCPCASClient Client { get; set; }
    private bool _gcpCasClientWasInjected = false;

    private GCPCASConfig _config;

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

    public void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
    {
        _logger.MethodEntry();
        GCPCASClientFromCAConnectionData(configProvider.CAConnectionData);
        _logger.MethodExit();
    }

    public Dictionary<string, PropertyConfigInfo> GetCAConnectorAnnotations()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        return GCPCASPluginConfig.GetPluginAnnotations();
    }

    public Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        return GCPCASPluginConfig.GetTemplateParameterAnnotations();
    }

    public List<string> GetProductIds()
    {
        _logger.MethodEntry();
        _logger.MethodExit();
        // IAnyCAPlugin 3.0.0 declares GetProductIds as synchronous and gives no CancellationToken, so this one wait stays
        // at the plugin boundary (baseline 9.5); the toolkit base class replaces it in stage M5. GetAwaiter().GetResult()
        // rather than .Result so a failure surfaces as the RpcException it always was, not wrapped in AggregateException.
        return Client.GetTemplates(CancellationToken.None).GetAwaiter().GetResult();
    }

    public async Task Ping()
    {
        _logger.MethodEntry();
        if (!_config.Enabled)
        {
            _logger.LogWarning($"The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping connectivity test...");
            _logger.MethodExit(LogLevel.Trace);
            return;
        }
        _logger.LogDebug("Pinging GCP CAS to validate connection");
        // IAnyCAPlugin gives Ping no token; the toolkit base class supplies one in stage M5.
        await Client.ValidateConnection(CancellationToken.None);
        _logger.MethodExit();
    }

    public Task ValidateCAConnectionInfo(Dictionary<string, object> connectionInfo)
    {
        _logger.MethodEntry();
        GCPCASClientFromCAConnectionData(connectionInfo);
        _logger.MethodExit();
        return Ping();
    }

    public Task ValidateProductInfo(EnrollmentProductInfo productInfo, Dictionary<string, object> connectionInfo)
    {
        _logger.MethodEntry();
        // WithEnrollmentProductInfo() validates that the custom parameters in EnrollmentProductInfo are valid
        new CreateCertificateRequestBuilder().WithEnrollmentProductInfo(productInfo);
        // If this method doesn't throw, the product info is valid
        return Task.CompletedTask;
    }

    public async Task Synchronize(BlockingCollection<AnyCAPluginCertificate> blockingBuffer, DateTime? lastSync, bool fullSync, CancellationToken cancelToken)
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

    public async Task<AnyCAPluginCertificate> GetSingleRecord(string caRequestID)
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

    public async Task<EnrollmentResult> Enroll(string csr, string subject, Dictionary<string, string[]> san, EnrollmentProductInfo productInfo, RequestFormat requestFormat, EnrollmentType enrollmentType)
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

    public async Task<int> Revoke(string caRequestID, string hexSerialNumber, uint revocationReason)
    {
        _logger.MethodEntry();
        _logger.LogDebug($"Revoking certificate withKeyfactor.PKI.Enums.EJBCA.EndEntityStatus request ID: {caRequestID}");

        // Google.Cloud.Security.PrivateCA.V1.RevocationReason has the same mapping as 
        // Keyfactor.PKI.Enums.EJBCA.EndEntityStatus
        // IAnyCAPlugin gives Revoke no token; the toolkit base class supplies one in stage M5.
        await Client.RevokeCertificate(caRequestID, (RevocationReason)revocationReason, CancellationToken.None);
        _logger.MethodExit();
        return (int)GcpCertificateStatus.ToGateway(CertStatus.Revoked);
    }

    /// <summary>
    /// Binds the Gateway's connection data with the toolkit binder. Applied defaults and ignored keys are logged at
    /// Information, warnings at Warning. Any refused value or failed rule (including a missing required setting while
    /// enabled) throws <see cref="ArgumentException"/>, the type the plugin has always thrown for missing settings;
    /// the message lists every problem and never contains a secret.
    /// </summary>
    private GCPCASConfig BindConnectionData(Dictionary<string, object> connectionData)
    {
        BindResult<GCPCASConfig> result = new ConfigBinder().Bind<GCPCASConfig>(connectionData);

        foreach (var notice in result.Notices)
        {
            _logger.LogInformation($"{notice}");
        }
        foreach (var warning in result.Warnings)
        {
            _logger.LogWarning($"{warning}");
        }

        if (!result.Success)
        {
            throw new ArgumentException(string.Join(" ", result.Errors));
        }

        return result.Config;
    }

    private void GCPCASClientFromCAConnectionData(Dictionary<string, object> connectionData)
    {
        _logger.MethodEntry();
        _logger.LogDebug($"Validating GCP CAS CA Connection properties");
        _config = BindConnectionData(connectionData);

        _logger.LogTrace($"GCPCASClientFromCAConnectionData - bound configuration: {Redactor.LogSafe(_config)}");

        if (!_config.Enabled)
        {
            _logger.LogWarning($"The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation and GCPCASClient creation...");
            _logger.MethodExit();
            return;
        }

        if (_gcpCasClientWasInjected && Client != null)
        {
            _logger.LogDebug("Not building a GCPCASClient - one was injected");
        }
        else
        {
            _logger.LogDebug("Creating new GCPCASClient instance.");
            Client = new GCPCASClient(_config.LocationId, _config.ProjectId, _config.CAPool, _config.CAId, _config.ServiceAccountKey);
        }

        if (_config.Enabled)
        {
            Client.Enable();
        }
        else
        {
            Client.Disable();
        }
        _logger.MethodExit();
    }
}
