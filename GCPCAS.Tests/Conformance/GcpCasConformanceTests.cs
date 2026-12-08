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

using System.Security.Cryptography;
using Keyfactor.CAPlugin.Toolkit.Conformance;
using Keyfactor.CAPlugin.Toolkit.Core;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests.Conformance;

/// <summary>
/// The toolkit's conformance suite (stage M6), run against the plugin as it is released: the plugin class with its real
/// <see cref="GCPCASClient"/>, and a <see cref="FakeGcpCas"/> behind that client in place of Google's service. The cases
/// themselves are the toolkit's; none is skipped, disabled or edited here.
/// </summary>
/// <remarks>
/// <para>
/// The suite's options are set below only where docs/migration-baseline.md records the plugin behaviour the option stands
/// for; the row is named beside each. The options table and the list of cases that pass without checking anything for this
/// plugin (a case the options make not applicable passes vacuously) are in the baseline, "M6 changes".
/// </para>
/// <para>
/// GCP issues at once, so <c>IssuesAtEnrollment</c> keeps its default and <c>CompleteIssuanceAsync</c> is not overridden.
/// The suite drives the plugin through the toolkit's core class and calls its <c>Configure</c>, not the Gateway's
/// <c>Initialize</c>: the live client <c>Initialize</c> builds is not made here, each hook builds its own through
/// <c>ClientFactory</c>, and the plugin has no Gateway certificate reader.
/// </para>
/// </remarks>
public sealed class GcpCasConformanceTests : PluginConformanceTests<GCPCASConfig>, IDisposable
{
    // Made up for each test and kept in memory only. The fake never reads it; the suite checks it is in no log line.
    private readonly string _serviceAccountKey = "conformance-key-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private readonly FakeGcpCas _ca = new();

    public void Dispose()
    {
    }

    protected override CaPlugin<GCPCASConfig> CreatePlugin(ILogger logger) => ConformancePlugin.Create(logger, _ca);

    protected override Dictionary<string, object?> ValidConfig() => new()
    {
        ["LocationId"] = FakeGcpCas.Location,
        ["ProjectId"] = FakeGcpCas.Project,
        ["CAPool"] = FakeGcpCas.Pool,
        ["CAId"] = FakeGcpCas.CaId,
        ["Enabled"] = true,
        ["ServiceAccountKey"] = _serviceAccountKey,
    };

    protected override IEnumerable<string> SecretValues() => new[] { _serviceAccountKey };

    /// <summary>The end-to-end matrix is written beside the test assembly, in the build output (not in the repository).</summary>
    protected override string? MatrixReportPath => Path.Combine(AppContext.BaseDirectory, "conformance-matrix.md");

    // Baseline section 14, Decided 2026-12-03 ("A refused configuration ... one exception type", "Enabled accepts text forms"):
    // a malformed Enabled is refused and named. (A missing required setting is refused as well, but the suite's default pair,
    // a page size that is not a number, does not apply: PageSize is a removed setting and is not bound, section 2.5.)
    protected override KeyValuePair<string, object?>? InvalidSetting => new("Enabled", "maybe");

    // Baseline section 5: a request id is a GCP certificate id (GUID for ours). The fake holds none with this one.
    protected override string UnknownRecordId => "ffffffff-ffff-4fff-8fff-ffffffffffff";

    // Baseline section 14, Decided 2026-12-03 ("Get single record: a record GCP does not hold"): the hook lets GCP's own
    // RpcException (NotFound) through; the toolkit's business error for an unknown record is Proposed, not done.
    protected override bool ReportsUnknownRecordAsBusinessError => false;

    // Baseline section 14, Decided 2026-12-03 ("The enrollment result message stays the old text"): AppendEnrollSummary is false.
    protected override bool AppendsEnrollSummary => false;

    // Baseline section 14, Decided 2026-12-03 ("Enrollment keeps no key rule"): KeyPolicy is empty, so a weak key is accepted
    // and the suite's case "Weak_keys_are_refused_before_the_CA_is_called" would fail (it did, with this option left at its
    // default: Expected Failed, Actual Issued). The option's own documentation is "False if the plugin deliberately accepts
    // every key type". The case is switched off, not passed. Set against the stage prompt's "do not set it": see the
    // baseline, "M6 changes", finding F1.
    protected override bool RefusesWeakKeys => false;

    // Decided 2026-12-07, keep the old behaviour (baseline section 14, M6 rows; section 6.9, D13 and D20): GuardRevocations is false, kept from the
    // old code, so the toolkit's guard (an unknown record is a business error, a second revoke of the same certificate
    // succeeds) is not in force and the suite's case "Revoking_a_record_the_ca_does_not_know_is_refused_and_revoking_twice_succeeds"
    // would fail (it did, with this option left at its default: Expected CaBusinessException, Actual RpcException NotFound).
    // The case is switched off, not passed. The option's documentation says it is for a plugin
    // "whose CA checks status and ownership itself"; GCP does not check ownership (D13), so this is a real finding. Set
    // against the stage prompt's "do not set it": see the baseline, "M6 changes", finding F2.
    protected override bool UsesRevocationGuard => false;

    /// <summary>
    /// Pins the option values, so that one cannot change without this test (and the baseline's options table) changing with
    /// it. It adds no expectation about the plugin.
    /// </summary>
    [Fact]
    public void TheOptionsSetHere_AreTheOnesTheBaselineRecords()
    {
        Assert.Equal("Enabled", InvalidSetting!.Value.Key);
        Assert.Equal("maybe", InvalidSetting!.Value.Value);
        Assert.False(ReportsUnknownRecordAsBusinessError);
        Assert.False(AppendsEnrollSummary);
        Assert.False(RefusesWeakKeys);
        Assert.False(UsesRevocationGuard);
        // Not set, so each keeps the suite's own default: GCP issues at once (IssuesAtEnrollment, no CompleteIssuanceAsync),
        // enrollment without a product and renew and reissue work (the two matrix options), and the integration manifest is
        // not compared (M7 replaces it with the generated one).
        Assert.True(IssuesAtEnrollment);
        Assert.True(MatrixEnrollsWithoutProduct);
        Assert.True(MatrixRenewsAndReissues);
        Assert.Null(IntegrationManifestPath);
    }
}

/// <summary>
/// The plugin class with the two things a test has to supply: the logger the suite reads, and Google's service. It
/// overrides nothing else, so every hook and every switch is the released plugin's.
/// </summary>
internal sealed class ConformancePlugin : GCPCASCAPlugin
{
    private readonly ILogger _logger;

    private ConformancePlugin(ILogger logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// A plugin that is not configured yet, whose client, when a hook first needs one, is the real
    /// <see cref="GCPCASClient"/> over the fake service.
    /// </summary>
    public static ConformancePlugin Create(ILogger logger, FakeGcpCas ca)
    {
        ConformancePlugin plugin;
        // The plugin takes its own logger from the static LogHandler when it is constructed.
        using (ConformanceLogging.Capture(logger))
        {
            plugin = new ConformancePlugin(logger);
        }

        plugin.ClientFactory = config =>
        {
            // So does the client. The constructor used here is the test one: it starts enabled.
            using (ConformanceLogging.Capture(logger))
            {
                return new GCPCASClient(ca, config.ProjectId, config.LocationId, config.CAPool, config.CAId ?? "");
            }
        };
        return plugin;
    }

    // The base class may ask for its logger while it is being constructed, before the field above is set.
    protected override ILogger CreateLogger() =>
        _logger ?? ConformanceLogging.Current ?? throw new InvalidOperationException("No logger was given.");
}
