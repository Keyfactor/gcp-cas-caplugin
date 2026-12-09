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

namespace Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

/// <summary>
/// <see cref="IGCPCASClient"/> exposes standard methods for the operations required by a full-featured AnyCA Gateway REST plugin.
/// </summary>
public interface IGCPCASClient
{
    /// <summary>
    /// Pings the CA to ensure it is reachable using the underlying authentication and connection information.
    /// Returns if the CA is reachable.
    /// </summary>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> passed to the Google SDK call.
    /// </param>
    /// <returns></returns>
    Task ValidateConnection(CancellationToken cancelToken);
    /// <summary>
    /// Retrieves the templates available in a GCP CAS project/region. 
    /// </summary>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> passed to the Google SDK call (every page is fetched with it).
    /// </param>
    /// <returns>
    /// A <see cref="Task"/> whose result is a <see cref="List{T}"/> of <see cref="string"/> containing the available <see cref="Google.Cloud.Security.PrivateCA.V1.CertificateTemplateName"/>s, with the "no template" entry last.
    /// </returns>
    Task<List<string>> GetTemplates(CancellationToken cancelToken);
    /// <summary>
    /// Downloads a certificate with the specified <paramref name="certificateId"/> in PEM format and stores it in a <see cref="AnyCAPluginCertificate"/>.
    /// </summary>
    /// <param name="certificateId">
    /// The Certificate ID of the certificate to download.
    /// </param>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> passed to the Google SDK call.
    /// </param>
    /// <returns>
    /// Returns a <see cref="Task"/> and task result as a <see cref="AnyCAPluginCertificate"/> containing the downloaded certificate.
    /// </returns>
    Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken);
    /// <summary>
    /// Downloads all certificates issued by the CA and stores them in a <see cref="BlockingCollection{T}"/>.
    /// </summary>
    /// <param name="certificatesBuffer">
    /// The <see cref="BlockingCollection{T}"/> to store the downloaded certificates.
    /// </param>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> to cancel the operation.
    /// </param>
    /// <returns>
    /// Returns a <see cref="Task"/> and task result as an <see cref="int"/> containing the number of downloaded certificates.
    /// </returns>
    Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null);
    /// <summary>
    /// Lists the issued certificates of the CA one at a time, for the toolkit's synchronization (which owns the Gateway's
    /// buffer). Same request, filter and per-certificate rules as <see cref="DownloadAllIssuedCertificates"/>.
    /// The default body exists only so that existing implementations (test doubles) that never take part in a
    /// synchronization keep compiling; <see cref="GCPCASClient"/> overrides it.
    /// </summary>
    /// <param name="issuedAfter">Only certificates updated at or after this time, when given.</param>
    /// <param name="cancelToken">The <see cref="CancellationToken"/> passed to the Google SDK call.</param>
    IAsyncEnumerable<AnyCAPluginCertificate> ListIssuedCertificates(DateTime? issuedAfter, CancellationToken cancelToken)
        => throw new NotSupportedException($"{GetType().Name} does not list certificates for synchronization.");
    /// <summary>
    /// The listing the toolkit's synchronization reads (<see cref="GCPCASClient.ListForToolkitSync"/>): the subject guard is left to
    /// the plugin, and each certificate comes with the id of the CA that issued it. The default body reads
    /// <see cref="ListIssuedCertificates"/> with no issuer, so that existing test doubles keep compiling.
    /// </summary>
    IAsyncEnumerable<ListedCertificate> ListForToolkitSync(DateTime? issuedAfter, CancellationToken cancelToken)
        => ListedCertificate.WithoutIssuer(ListIssuedCertificates(issuedAfter, cancelToken));
    /// <summary>
    /// Enrolls a certificate using a configured <see cref="ICreateCertificateRequestBuilder"/> and returns the result.
    /// </summary>
    /// <param name="certificateRequestBuilder">
    /// The <see cref="ICreateCertificateRequestBuilder"/> to use for the enrollment. Must be configured before calling this method.
    /// </param>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> to cancel the operation.
    /// </param>
    /// <returns>
    /// Returns a <see cref="Task"/> and task result as an <see cref="EnrollmentResult"/> containing the result of the enrollment.
    /// </returns>
    Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken);
    /// <summary>
    /// Revokes a certificate with the specified <paramref name="certificateId"/> and <paramref name="reason"/>.
    /// </summary>
    /// <param name="certificateId">
    /// The Certificate ID of the certificate to revoke.
    /// </param>
    /// <param name="reason">
    /// The <see cref="RevocationReason"/> to revoke the certificate.
    /// </param>
    /// <param name="cancelToken">
    /// The <see cref="CancellationToken"/> passed to the Google SDK call.
    /// </param>
    /// <returns></returns>
    Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken);
}

/// <summary>A listed certificate and the id of the GCP CA that issued it (null when GCP gives none).</summary>
public sealed record ListedCertificate(AnyCAPluginCertificate Certificate, string IssuerCaId)
{
    internal static async IAsyncEnumerable<ListedCertificate> WithoutIssuer(IAsyncEnumerable<AnyCAPluginCertificate> certificates)
    {
        await foreach (AnyCAPluginCertificate certificate in certificates)
        {
            yield return new ListedCertificate(certificate, null);
        }
    }
}
