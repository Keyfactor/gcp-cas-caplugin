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

using System.Collections.Generic;
using System.Linq;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

public class GCPCASPluginConfig
{
    // The GCP CAS API doesn't require certificate templates - always give the user the option
    // to use the default template which is the same as the no-template name
    public const string NoTemplateName = "Default";
    public const int DefaultCertificateLifetime = 365;

    public class ConfigConstants
    {
        public const string ProjectId = "ProjectId";
        public const string LocationId = "LocationId";
        public const string CAPool = "CAPool";
        public const string CAId = "CAId";
        public const string Enabled = "Enabled";
        public const string ServiceAccountKey = "ServiceAccountKey";
    }

    /// <summary>
    /// Operator-facing text of each CA connection setting. One copy, used by <see cref="GCPCASConfig"/> (the toolkit
    /// setting attributes) and by <see cref="GetPluginAnnotations"/>, so the two cannot drift. The wording is the
    /// wording the plugin has always shown (and integration-manifest.json repeats).
    /// </summary>
    public static class ConfigDescriptions
    {
        public const string LocationId = "The GCP location ID where the project containing the target GCP CAS CA is located. For example, 'us-central1'.";
        public const string ProjectId = "The GCP project ID where the target GCP CAS CA is located";
        public const string CAPool = "The CA Pool ID in GCP CAS to use for certificate operations. If the CA Pool has resource name `projects/my-project/locations/us-central1/caPools/my-pool`, this field should be set to `my-pool`";
        public const string CAId = "The CA ID of a CA in the same CA Pool as CAPool. For example, to issue certificates from a CA with resource name `projects/my-project/locations/us-central1/caPools/my-pool/certificateAuthorities/my-ca`, this field should be set to `my-ca`.";
        public const string Enabled = "Flag to Enable or Disable gateway functionality. Disabling is primarily used to allow creation of the CA prior to configuration information being available.";
        public const string ServiceAccountKey = "Optional JSON service account key for GCP authentication. When provided, this is used instead of Application Default Credentials (ADC). This is recommended for containerized environments where mounting a credentials file is not practical. Leave empty to use ADC.";
    }

    public static class EnrollmentParametersConstants
    {
        public const string CertificateLifetimeDays = "CertificateLifetimeDays";
    }

    /// <summary>
    /// Operator-facing text of each enrollment (template) parameter. One copy, used by
    /// <see cref="GetTemplateParameterAnnotations"/> and by <see cref="GCPCASProductConfig"/> (the manifest generator).
    /// The "365" in the text is <see cref="DefaultCertificateLifetime"/>; a test keeps the two together.
    /// </summary>
    public static class EnrollmentParameterDescriptions
    {
        public const string CertificateLifetimeDays = "The desired lifetime, in days, of the issued certificate. Used by GCP to create the `not_before_time` and `not_after_time` fields in the signed X.509 certificate. If the lifetime extends past the life of any CA in the issuing chain, this value will be truncated. Additionally, if the lifetime extends past the CA Pool's Maximum Lifetime, this value will be truncated accordingly. The default value is 365 days.";
    }

    public static Dictionary<string, PropertyConfigInfo> GetPluginAnnotations()
    {
        return new Dictionary<string, PropertyConfigInfo>()
        {
            [ConfigConstants.LocationId] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.LocationId,
                Hidden = false,
                DefaultValue = "",
                Type = "String"
            },
            [ConfigConstants.ProjectId] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.ProjectId,
                Hidden = false,
                DefaultValue = "",
                Type = "String"
            },
            [ConfigConstants.CAPool] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.CAPool,
                Hidden = false,
                DefaultValue = "",
                Type = "String"
            },
            [ConfigConstants.CAId] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.CAId,
                Hidden = false,
                DefaultValue = "",
                Type = "String"
            },
            [ConfigConstants.Enabled] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.Enabled,
                Hidden = false,
                DefaultValue = true,
                Type = "Boolean"
            },
            [ConfigConstants.ServiceAccountKey] = new PropertyConfigInfo()
            {
                Comments = ConfigDescriptions.ServiceAccountKey,
                Hidden = true,
                DefaultValue = "",
                Type = "Secret"
            },
            // New in 2.0, from the toolkit (1.3 had its own SubjectSkipPattern). Its text and prefilled value are the
            // toolkit's, read from its definition so the two cannot drift; blank turns the pattern off.
            [SubjectSkipPattern.Name] = new PropertyConfigInfo()
            {
                Comments = SubjectSkipPattern.Description,
                Hidden = false,
                DefaultValue = SubjectSkipPattern.DefaultValue ?? "",
                Type = "String"
            },
        };
    }

    private static ConfigAnnotation SubjectSkipPattern =>
        SettingSchema.Annotations(typeof(GCPCASConfig)).Single(a => a.Name == "SubjectSkipPattern");

    public static Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
    {
        return new Dictionary<string, PropertyConfigInfo>()
        {
            [EnrollmentParametersConstants.CertificateLifetimeDays] = new PropertyConfigInfo()
            {
                Comments = EnrollmentParameterDescriptions.CertificateLifetimeDays,
                Hidden = false,
                DefaultValue = DefaultCertificateLifetime,
                Type = "Number"
            },
        };
    }
}

