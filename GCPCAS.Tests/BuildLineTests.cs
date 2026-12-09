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

using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS.Tests;

/// <summary>The toolkit's build line, with what this plugin adds to it.</summary>
public class BuildLineTests
{
    [Fact]
    public void TheBuildLine_NamesThePlugin_TheToolkit_AndTheSubjectGuardsLibraries()
    {
        string line = new GCPCASCAPlugin().DescribeBuild();

        Assert.StartsWith("Plugin build: GCPCASCAPlugin assembly ", line);
        Assert.Contains("loaded from '", line);
        Assert.Contains("; toolkit Keyfactor.CAPlugin.Toolkit.Core assembly ", line);
        Assert.Contains("BouncyCastle.Cryptography assembly ", line);
        Assert.Contains("Keyfactor.PKI assembly ", line);
        // BouncyCastle 2.6.2 keeps assembly version 2.0.0.0, so the file version must be in the line.
        Assert.Matches(@"BouncyCastle\.Cryptography assembly [\d.]+, file 2\.\d+\.\d+", line);
        Assert.Contains("SubjectGuard='BouncyCastle X509Name with Keyfactor.PKI OIDLookup (gateway name table)'", line);
    }
}
