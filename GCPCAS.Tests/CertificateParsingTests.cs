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

using System.Security.Cryptography.X509Certificates;
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Pki;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M4, certificate parsing. The plugin hands GCP's <c>PemCertificate</c> to the Gateway as the PEM text it received (with
/// headers, leaf only) and parses it itself in two places: the sync subject guard (skip decision) and the sync diagnostics (log
/// only). The inputs below are generated at run time as the older tests do. Each row records what the plugin decides today, and
/// what the toolkit's <see cref="CertificateChain"/> would decide for the same text. They differ for six of the rows, which is why
/// the plugin does not use <see cref="CertificateChain"/> yet (baseline section 13 and the Proposed rows in section 14): the
/// plugin tests below must keep passing, and a future adoption has to change the second theory on purpose.
/// </summary>
public class CertificateParsingTests : IDisposable
{
    private readonly X509Certificate2 _root = M4Support.Pki.Make("Test Root CA", null, true, days: 90);
    private readonly X509Certificate2 _intermediate;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2 _selfSigned = M4Support.Pki.Make("self.example.test");
    private readonly X509Certificate2 _otherSelfSigned = M4Support.Pki.Make("other.example.test");
    private readonly X509Certificate2 _trailingBackslash = M4Support.Pki.Make(@"shape1.lab.test\");

    private const string FakeBlock = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    public CertificateParsingTests()
    {
        _intermediate = M4Support.Pki.Make("Test Issuing CA", _root, true, days: 60);
        _leaf = M4Support.Pki.Make("leaf.example.test", _intermediate);
    }

    public void Dispose()
    {
        _root.Dispose();
        _intermediate.Dispose();
        _leaf.Dispose();
        _selfSigned.Dispose();
        _otherSelfSigned.Dispose();
        _trailingBackslash.Dispose();
    }

    /// <summary>The input text of each case.</summary>
    private string Text(string name)
    {
        string Pem(X509Certificate2 c) => M4Support.Pki.Pem(c);
        return name switch
        {
            "leaf pem" => Pem(_leaf),
            "leaf pem without final newline" => Pem(_leaf).TrimEnd(),
            "leaf pem with CRLF" => Pem(_leaf).Replace("\n", "\r\n"),
            "text before the pem" => "Subject: x\nIssuer: y\n" + Pem(_leaf),
            "other block before the certificate" => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + Pem(_selfSigned),
            "chain leaf, issuer, root" => Pem(_leaf) + Pem(_intermediate) + Pem(_root),
            "chain root, issuer, leaf" => Pem(_root) + Pem(_intermediate) + Pem(_leaf),
            "chain issuer, leaf" => Pem(_intermediate) + Pem(_leaf),
            "same certificate twice" => Pem(_leaf) + Pem(_leaf),
            "two unrelated certificates" => Pem(_selfSigned) + Pem(_otherSelfSigned),
            "empty" => "",
            "blanks" => "  \n\t ",
            "garbage text" => "this is not a certificate",
            "der base64, one line" => Convert.ToBase64String(_selfSigned.RawData),
            "der base64, wrapped" => Convert.ToBase64String(_selfSigned.RawData, Base64FormattingOptions.InsertLineBreaks),
            "pem with unreadable body" => FakeBlock,
            "leaf then unreadable block" => Pem(_leaf) + FakeBlock,
            "unreadable block then leaf" => FakeBlock + Pem(_leaf),
            "wrong pem label" => Pem(_selfSigned).Replace("CERTIFICATE", "X509 CERTIFICATE"),
            "subject ends in a backslash" => Pem(_trailingBackslash),
            _ => throw new ArgumentOutOfRangeException(nameof(name), name, null),
        };
    }

    // name, the plugin accepts it (guard lets it through), the toolkit's CertificateChain would parse it
    public static IEnumerable<object[]> Cases => new[]
    {
        new object[] { "leaf pem", true, true },
        new object[] { "leaf pem without final newline", true, true },
        new object[] { "leaf pem with CRLF", true, true },
        new object[] { "text before the pem", true, true },
        new object[] { "other block before the certificate", true, true },
        new object[] { "chain leaf, issuer, root", false, true },       // differs
        new object[] { "chain root, issuer, leaf", false, true },       // differs
        new object[] { "chain issuer, leaf", false, true },             // differs
        new object[] { "same certificate twice", false, true },         // differs
        new object[] { "two unrelated certificates", false, false },
        new object[] { "empty", false, false },
        new object[] { "blanks", false, false },
        new object[] { "garbage text", false, false },
        new object[] { "der base64, one line", false, true },           // differs
        new object[] { "der base64, wrapped", false, true },            // differs
        new object[] { "pem with unreadable body", false, false },
        new object[] { "leaf then unreadable block", false, false },
        new object[] { "unreadable block then leaf", false, false },
        new object[] { "wrong pem label", false, false },
        new object[] { "subject ends in a backslash", false, true },    // plugin: BouncyCastle subject check; toolkit: parses
    };

    // ---- what the plugin decides today (these must keep passing) ------------------------------------------------------

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task SyncGuard_DecidesAsItAlwaysHas(string name, bool pluginAccepts, bool toolkitParses)
    {
        _ = toolkitParses;
        string text = Text(name);
        var certificate = new Certificate { CertificateName = M4Support.Name("id-1"), PemCertificate = text };
        List<AnyCAPluginCertificate> buffered = new();

        var logs = await M4Support.CaptureLogs(async () => buffered = await M4Support.Sync(certificate));

        if (pluginAccepts)
        {
            AnyCAPluginCertificate handed = Assert.Single(buffered);
            Assert.Equal(text, handed.Certificate); // the Gateway gets the text GCP sent, with headers, unchanged
            Assert.DoesNotContain(logs, l => l.Level == LogLevel.Error);
        }
        else
        {
            Assert.Empty(buffered);
            Assert.Contains(logs, l => l.Level == LogLevel.Error && l.Text.Contains("[SYNC-SKIP] Skipping certificate id-1"));
        }
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task SyncDiagnostics_LogAsTheyAlwaysHave_AndTheTextIsHandedOverUnchanged(string name, bool pluginAccepts, bool toolkitParses)
    {
        _ = toolkitParses;
        string text = Text(name);
        var fake = new M4Support.FakeCasClient { Certificate = new Certificate { CertificateName = M4Support.Name("id-1"), PemCertificate = text } };
        AnyCAPluginCertificate? result = null;

        var logs = await M4Support.CaptureLogs(async () => result = await M4Support.Client(fake).DownloadCertificate("id-1", CancellationToken.None));

        Assert.Equal(text, result!.Certificate);  // get single record never alters or parses the text it returns
        Assert.Equal(40, result.Status);
        List<string> diag = logs.Where(l => l.Text.Contains("[SYNC-DIAG]")).Select(l => $"{l.Level}: {l.Text}").ToList();
        if (text.Length == 0)
        {
            Assert.Contains(diag, l => l.StartsWith("Warning") && l.Contains("PemCertificate is NULL or EMPTY"));
        }
        else if (name == "subject ends in a backslash" || pluginAccepts)
        {
            // parsed by .NET: this diagnostic does not apply the BouncyCastle subject check
            Assert.Contains(diag, l => l.StartsWith("Debug") && l.Contains("parsed OK"));
        }
        else
        {
            Assert.Contains(diag, l => l.StartsWith("Warning") && l.Contains("FAILED to parse PemCertificate"));
        }
    }

    [Fact]
    public async Task Enroll_ReturnsTheLeafPemWithHeaders_AndDropsTheChainGcpSends()
    {
        string leafPem = M4Support.Pki.Pem(_leaf);
        var returned = new Certificate
        {
            CertificateName = M4Support.Name("new-1"),
            PemCertificate = leafPem,
        };
        returned.PemCertificateChain.Add(M4Support.Pki.Pem(_intermediate));
        returned.PemCertificateChain.Add(M4Support.Pki.Pem(_root));
        var fake = new M4Support.FakeCasClient { Certificate = returned };

        EnrollmentResult result = await M4Support.Client(fake).Enroll(new M4Support.BuilderStub(), CancellationToken.None);

        Assert.Equal(leafPem, result.Certificate);
        Assert.Contains("-----BEGIN CERTIFICATE-----", result.Certificate);
        Assert.Equal(40, result.Status);
    }

    [Fact]
    public async Task SyncGuard_KeepsTheSubjectCheckInBouncyCastle_ForACertificateTheToolkitCanParse()
    {
        // The row 'subject ends in a backslash' above: .NET and the toolkit read it, the Gateway's BouncyCastle parse does not.
        string text = Text("subject ends in a backslash");
        Assert.True(CertificateChain.TryParse(text, out CertificateChain? chain));
        using (chain)
        {
            Assert.EndsWith(@"\", chain!.EndEntity.Subject);
        }

        var certificate = new Certificate { CertificateName = M4Support.Name("shape1"), PemCertificate = text };
        Assert.Empty(await M4Support.Sync(certificate));
    }

    // ---- what the toolkit's CertificateChain would decide for the same text (documents the differences) --------------------

    [Theory]
    [MemberData(nameof(Cases))]
    public void ToolkitCertificateChain_Decision_ForTheSameText(string name, bool pluginAccepts, bool toolkitParses)
    {
        _ = pluginAccepts;
        string text = Text(name);

        bool parsed = CertificateChain.TryParse(text, out CertificateChain? chain);
        chain?.Dispose();

        Assert.Equal(toolkitParses, parsed);
    }

    [Fact]
    public void ToolkitCertificateChain_PicksTheLeafByRelation_NotByPosition()
    {
        // What the old parser could not do and the toolkit does: whatever the order, the end-entity is the certificate that
        // issued none of the others. Not used by the plugin (see the class summary).
        foreach (string name in new[] { "chain leaf, issuer, root", "chain root, issuer, leaf", "chain issuer, leaf" })
        {
            Assert.True(CertificateChain.TryParse(Text(name), out CertificateChain? chain));
            using (chain)
            {
                Assert.Equal(_leaf.Subject, chain!.EndEntity.Subject);
            }
        }
    }
}
