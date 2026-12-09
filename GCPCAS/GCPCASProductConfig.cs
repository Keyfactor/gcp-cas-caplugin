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

using Keyfactor.CAPlugin.Toolkit.Config;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

/// <summary>
/// The enrollment (template) parameters of the GCP CAS plugin, declared for the manifest generator only
/// (<c>caplugin-manifest --product-config-type</c>), so that <c>enrollment_config</c> in integration-manifest.json is
/// generated from code.
/// </summary>
/// <remarks>
/// This class is deliberately NOT the plugin's <c>ProductConfigType</c> and nothing binds it. A product class on the
/// plugin would bind the parameters at enrollment and product validation and refuse a <c>CertificateLifetimeDays</c>
/// that is not a whole number, where the decided behaviour is to keep 365 days and warn (baseline section 3, M5 run 7).
/// The request builder still reads the parameter itself, and the Gateway is still shown the hand-written
/// <see cref="GCPCASPluginConfig.GetTemplateParameterAnnotations"/>. The name, description and default here are the
/// same constants those use. <c>ExtensionData-*</c> parameters have no fixed name and are not declared.
/// </remarks>
public sealed class GCPCASProductConfig
{
    [Setting(Description = GCPCASPluginConfig.EnrollmentParameterDescriptions.CertificateLifetimeDays, Default = GCPCASPluginConfig.DefaultCertificateLifetime)]
    public int CertificateLifetimeDays { get; set; }
}
