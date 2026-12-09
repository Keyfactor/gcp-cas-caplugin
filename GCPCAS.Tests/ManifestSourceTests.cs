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

using System.Reflection;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Extensions.CAPlugin.GCPCAS;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M7: <see cref="GCPCASProductConfig"/> exists only so the manifest generator can write <c>enrollment_config</c>.
/// These tests keep it saying what the Gateway is shown by the hand-written template annotations.
/// </summary>
public class ManifestSourceTests
{
    [Fact]
    public void ProductConfigClass_DeclaresExactlyTheTemplateParametersTheGatewayIsShown()
    {
        Dictionary<string, PropertyConfigInfo> shown = GCPCASPluginConfig.GetTemplateParameterAnnotations();

        var declared = typeof(GCPCASProductConfig).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => (Property: p, Setting: p.GetCustomAttribute<SettingAttribute>()))
            .Where(x => x.Setting != null)
            .ToList();

        Assert.Equal(shown.Keys.OrderBy(k => k, StringComparer.Ordinal), declared.Select(x => x.Property.Name).OrderBy(k => k, StringComparer.Ordinal));
        foreach (var (property, setting) in declared)
        {
            PropertyConfigInfo annotation = shown[property.Name];
            Assert.Equal(annotation.Comments, setting!.Description);
            Assert.Equal(annotation.DefaultValue, setting.Default);
        }
    }

    [Fact]
    public void CertificateLifetimeDaysDescription_NamesTheDefaultTheBuilderUses()
    {
        Assert.EndsWith(
            $"The default value is {GCPCASPluginConfig.DefaultCertificateLifetime} days.",
            GCPCASPluginConfig.EnrollmentParameterDescriptions.CertificateLifetimeDays);
    }
}
