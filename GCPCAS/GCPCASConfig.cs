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
using Keyfactor.CAPlugin.Toolkit.Config;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS;

/// <summary>
/// The CA connection settings of the GCP CAS plugin, bound by the toolkit's <see cref="ConfigBinder"/>.
/// Names and defaults are those the Gateway has always been shown (<see cref="GCPCASPluginConfig.GetPluginAnnotations"/>).
/// </summary>
/// <remarks>
/// The shared settings <see cref="PluginConfigBase"/> brings along that this plugin never offered are removed. The base
/// class's own <c>Enabled</c> is kept under the same name with the plugin's description and a default of true.
/// </remarks>
[SettingOverride(nameof(Enabled), Description = GCPCASPluginConfig.ConfigDescriptions.Enabled, Default = true)]
[SettingOverride(nameof(PageSize), Remove = true)]
[SettingOverride(nameof(SyncFilterDays), Remove = true)]
[SettingOverride(nameof(ForceCompleteSync), Remove = true)]
[SettingOverride(nameof(IgnoreExpired), Remove = true)]
[SettingOverride(nameof(SyncFailureRatio), Remove = true)]
[SettingOverride(nameof(SyncFailureMinSample), Remove = true)]
[SettingOverride(nameof(TraceHttp), Remove = true)]
[SettingOverride(nameof(MaxExtraWorkPerSync), Remove = true)]
[SettingOverride(nameof(EnableExperimentalFeatures), Remove = true)]
[SettingOrder("LocationId", "ProjectId", "CAPool", "CAId", "Enabled", "ServiceAccountKey", "SubjectSkipPattern")]
public sealed class GCPCASConfig : PluginConfigBase
{
    // LocationId, ProjectId and CAPool are required while the plugin is enabled. They are not marked Required = true
    // because the Gateway has always been shown an empty-string default for them, and the toolkit counts a setting that
    // has a Default as supplied (a Required setting with Default = "" is never reported missing). The rule is in Validate().

    [Setting(Description = GCPCASPluginConfig.ConfigDescriptions.LocationId, Default = "")]
    public string LocationId { get; set; }

    [Setting(Description = GCPCASPluginConfig.ConfigDescriptions.ProjectId, Default = "")]
    public string ProjectId { get; set; }

    [Setting(Description = GCPCASPluginConfig.ConfigDescriptions.CAPool, Default = "")]
    public string CAPool { get; set; }

    [Setting(Description = GCPCASPluginConfig.ConfigDescriptions.CAId, Default = "")]
    public string CAId { get; set; }

    // Literal only: the key is JSON pasted into the CA record and is used exactly as given, as before. With
    // SecretSources.Literal alone a value that begins "env:" or "file:" is not treated as a reference.
    [Setting(Description = GCPCASPluginConfig.ConfigDescriptions.ServiceAccountKey, Secret = true, Sources = SecretSources.Literal)]
    public string ServiceAccountKey { get; set; }

    /// <summary>
    /// LocationId, ProjectId and CAPool must have a value while the CA is enabled; CAId and ServiceAccountKey are
    /// optional. The message is the one the plugin has always used.
    /// </summary>
    public override IEnumerable<string> Validate()
    {
        foreach (string message in base.Validate())
        {
            yield return message;
        }

        if (!Enabled)
        {
            yield break;
        }

        var missingFields = new List<string>();
        if (string.IsNullOrEmpty(LocationId)) missingFields.Add(nameof(LocationId));
        if (string.IsNullOrEmpty(ProjectId)) missingFields.Add(nameof(ProjectId));
        if (string.IsNullOrEmpty(CAPool)) missingFields.Add(nameof(CAPool));

        if (missingFields.Count > 0)
        {
            yield return $"The following required fields are missing or empty: {string.Join(", ", missingFields)}";
        }
    }
}
