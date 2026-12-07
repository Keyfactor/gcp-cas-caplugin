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

using System;
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.PKI.Enums.EJBCA;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

/// <summary>
/// The one place the plugin decides which Gateway status a GCP certificate or enrollment outcome becomes.
/// </summary>
/// <remarks>
/// GCP returns no status word for a certificate, so the toolkit's <see cref="StatusMap"/> (a map from the CA's status text
/// to <see cref="CertStatus"/>) has nothing to map. The state is derived from <c>RevocationDetails</c> instead, as the plugin
/// always has, and expressed in the toolkit's neutral <see cref="CertStatus"/>. The toolkit Gateway package converts the
/// other way only (<c>GatewayMapping.FromGateway</c>); its preview.13 XML documents no public member from
/// <see cref="CertStatus"/> to the Gateway number, so the numbers the plugin has always reported are fixed here
/// (GENERATED 40, REVOKED 50, FAILED 11). The plugin's records and outcomes also carry the number itself in
/// <c>GatewayStatusCode</c>; this table is what the synchronization mapping falls back to and what the enrollment hook
/// compares the client's status with. <see cref="CertStatus"/> has no cancelled member, so a cancelled enrollment keeps its
/// own constant (CANCELLED 100), carried to the Gateway as <c>GatewayStatusCode</c>.
/// </remarks>
internal static class GcpCertificateStatus
{
    /// <summary>Status of an enrollment the requester cancelled (<see cref="CertStatus"/> cannot say it).</summary>
    internal const EndEntityStatus Cancelled = EndEntityStatus.CANCELLED;

    /// <summary>
    /// A certificate is revoked if and only if GCP gives revocation details; otherwise it is issued. Expiry is not a state
    /// here. Never returns <see cref="CertStatus.Unknown"/> or <see cref="CertStatus.Pending"/>: GCP issues at once.
    /// </summary>
    internal static CertStatus FromRevocationDetails(Certificate.Types.RevocationDetails revocationDetails)
        => revocationDetails != null ? CertStatus.Revoked : CertStatus.Issued;

    /// <summary>
    /// The Gateway status for a state this plugin can produce. <see cref="CertStatus.Unknown"/> and
    /// <see cref="CertStatus.Pending"/> are states the plugin never reaches (no status words, no pending orders);
    /// rather than guess a number for them the method throws, so a future code path that produces one fails loudly in a test.
    /// </summary>
    internal static EndEntityStatus ToGateway(CertStatus status) => status switch
    {
        CertStatus.Issued => EndEntityStatus.GENERATED,
        CertStatus.Revoked => EndEntityStatus.REVOKED,
        CertStatus.Failed => EndEntityStatus.FAILED,
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "GCP CAS never reports this state; no Gateway status is defined for it."),
    };
}
