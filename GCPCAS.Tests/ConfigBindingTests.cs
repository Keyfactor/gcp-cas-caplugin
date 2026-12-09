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

using System.Collections.Concurrent;
using System.Text.Json;
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// Stage M2: the CA connection settings, bound by the toolkit binder. One group per setting: bound, defaulted, malformed.
/// Where the new binder differs from the old System.Text.Json parsing the test says so; the difference is recorded as a
/// "Behaviour changes" row in docs/migration-baseline.md section 14.
/// </summary>
public class ConfigBindingTests : IDisposable
{
    // Not a credential: a made-up marker that must never be echoed.
    private const string KeyMarker = "NOT-A-REAL-KEY-MARKER-0123456789";
    private static readonly string FakeKeyJson = "{\"type\":\"service_account\",\"private_key\":\"" + KeyMarker + "\"}";

    public ConfigBindingTests()
    {
        Redactor.Clear();
    }

    public void Dispose()
    {
        Redactor.Clear();
    }

    private static Dictionary<string, object> Valid(params (string Key, object Value)[] overrides)
    {
        var data = new Dictionary<string, object>
        {
            ["LocationId"] = "us-central1",
            ["ProjectId"] = "my-project",
            ["CAPool"] = "my-pool",
            ["CAId"] = "my-ca",
            ["Enabled"] = true,
        };
        foreach (var (key, value) in overrides)
        {
            data[key] = value;
        }
        return data;
    }

    private static BindResult<GCPCASConfig> Bind(Dictionary<string, object> data) => new ConfigBinder().Bind<GCPCASConfig>(data.Select(kv => new KeyValuePair<string, object?>(kv.Key, kv.Value)));

    private static string AllText(BindResult<GCPCASConfig> result) =>
        string.Join("\n", result.Errors.Select(e => e.ToString()).Concat(result.Notices.Select(n => n.ToString())).Concat(result.Warnings.Select(w => w.ToString())));

    private static JsonElement ParseJson(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static string Read(GCPCASConfig cfg, string name) => name switch
    {
        "LocationId" => cfg.LocationId,
        "ProjectId" => cfg.ProjectId,
        _ => cfg.CAPool,
    };

    // ---- LocationId, ProjectId, CAPool (required while enabled) ---------------------------------------------------

    [Theory]
    [InlineData("LocationId")]
    [InlineData("ProjectId")]
    [InlineData("CAPool")]
    public void RequiredSetting_Bound(string name)
    {
        var result = Bind(Valid((name, "value-1")));

        Assert.True(result.Success);
        Assert.Equal("value-1", Read(result.Config!, name));
    }

    [Theory]
    [InlineData("LocationId")]
    [InlineData("ProjectId")]
    [InlineData("CAPool")]
    public void RequiredSetting_Missing_WhileEnabled_IsRefusedWithTheOldMessage(string name)
    {
        var data = Valid();
        data.Remove(name);

        var result = Bind(data);

        Assert.False(result.Success);
        Assert.Null(result.Config);
        // Exactly the text the hand-written check produced.
        Assert.Equal($"The following required fields are missing or empty: {name}", Assert.Single(result.Errors).ToString());
    }

    [Fact]
    public void RequiredSettings_AllMissing_WhileEnabled_ListsEveryNameInTheOldOrder()
    {
        var result = Bind(new Dictionary<string, object> { ["Enabled"] = true });

        Assert.Equal("The following required fields are missing or empty: LocationId, ProjectId, CAPool", Assert.Single(result.Errors).ToString());
    }

    [Fact]
    public void RequiredSettings_Missing_WhileDisabled_AreNotChecked()
    {
        var result = Bind(new Dictionary<string, object> { ["Enabled"] = false });

        Assert.True(result.Success);
        Assert.False(result.Config!.Enabled);
        // Defaulted: an absent string setting is "" (the annotation default); the old code left it null. Nothing reads the difference.
        Assert.Equal("", result.Config.LocationId);
        Assert.Equal("", result.Config.ProjectId);
        Assert.Equal("", result.Config.CAPool);
    }

    [Theory]
    [InlineData("LocationId")]
    [InlineData("ProjectId")]
    [InlineData("CAPool")]
    public void RequiredSetting_BlankValue_CountsAsMissing_BehaviourChangeProposed(string name)
    {
        // Old: string.IsNullOrEmpty, so "  " passed the check and failed later at Google. New: a blank value counts as not supplied.
        var result = Bind(Valid((name, "   ")));

        Assert.False(result.Success);
        Assert.Contains(name, Assert.Single(result.Errors).ToString());
    }

    [Theory]
    [InlineData("LocationId")]
    [InlineData("ProjectId")]
    [InlineData("CAPool")]
    public void RequiredSetting_Number_IsTakenAsText_BehaviourChangeProposed(string name)
    {
        // Old: JsonException (a number where a string is expected). New: any object with a text form binds.
        var result = Bind(Valid((name, 123)));

        Assert.True(result.Success);
        Assert.Equal("123", Read(result.Config!, name));
    }

    [Fact]
    public void SettingNames_AreMatchedWithoutRegardToCase_BehaviourChangeProposed()
    {
        // Old: exact case only (a key "projectid" was ignored and the field reported missing).
        var data = new Dictionary<string, object> { ["locationid"] = "us", ["PROJECTID"] = "p", ["capool"] = "pool" };

        var result = Bind(data);

        Assert.True(result.Success);
        Assert.Equal("us", result.Config!.LocationId);
        Assert.Equal("p", result.Config.ProjectId);
        Assert.Equal("pool", result.Config.CAPool);
    }

    [Fact]
    public void RequiredSetting_ValuesFromJsonElement_Bind()
    {
        // The Gateway may deliver System.Text.Json elements; the old code round-tripped them through the serializer.
        var data = new Dictionary<string, object>
        {
            ["LocationId"] = ParseJson("\"us-central1\""),
            ["ProjectId"] = ParseJson("\"my-project\""),
            ["CAPool"] = ParseJson("\"my-pool\""),
            ["Enabled"] = ParseJson("true"),
        };

        var result = Bind(data);

        Assert.True(result.Success);
        Assert.Equal("us-central1", result.Config!.LocationId);
        Assert.True(result.Config.Enabled);
    }

    // ---- CAId (optional) ----------------------------------------------------------------------------------------------

    [Fact]
    public void CAId_Bound()
    {
        var result = Bind(Valid(("CAId", "my-ca")));

        Assert.True(result.Success);
        Assert.Equal("my-ca", result.Config!.CAId);
    }

    [Fact]
    public void CAId_Missing_IsOptionalAndDefaultsToEmpty()
    {
        var data = Valid();
        data.Remove("CAId");

        var result = Bind(data);

        Assert.True(result.Success);
        // Old: null. Every reader of CAId uses string.IsNullOrEmpty (GCPCASClient.cs), so null and "" both mean "pool level".
        Assert.Equal("", result.Config!.CAId);
    }

    [Fact]
    public void CAId_BlankOrNumber_BehaviourChangeProposed()
    {
        // Old: a blank string was kept verbatim (and, being non-empty, selected a CA named "  "); a number threw JsonException.
        Assert.Equal("", Bind(Valid(("CAId", "  "))).Config!.CAId);
        Assert.Equal("42", Bind(Valid(("CAId", 42))).Config!.CAId);
    }

    // ---- Enabled -------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void Enabled_Bound_Boolean(bool supplied, bool expected)
    {
        Assert.Equal(expected, Bind(Valid(("Enabled", supplied))).Config!.Enabled);
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    [InlineData("False", false)]
    [InlineData("yes", true)]
    [InlineData("off", false)]
    [InlineData("0", false)]
    public void Enabled_Bound_Text_BehaviourChangeProposed(string supplied, bool expected)
    {
        // Old: the string "false" threw JsonException, and so did every other text form.
        var result = Bind(Valid(("Enabled", supplied)));

        Assert.True(result.Success);
        Assert.Equal(expected, result.Config!.Enabled);
    }

    [Fact]
    public void Enabled_Bound_JsonElementFalse_IsDisabled()
    {
        Assert.False(Bind(Valid(("Enabled", ParseJson("false")))).Config!.Enabled);
    }

    [Fact]
    public void Enabled_Missing_MeansTrue_Decided()
    {
        // Decided 2026-12-03 (section 14, Q5): a missing Enabled is true, as annotated. The old code bound false.
        var data = Valid();
        data.Remove("Enabled");

        var result = Bind(data);

        Assert.True(result.Success);
        Assert.True(result.Config!.Enabled);
    }

    [Fact]
    public void Enabled_Missing_AndRequiredFieldsMissing_IsRefused()
    {
        // Follows from the decision above: an entry with no keys at all is an enabled, incomplete CA.
        var result = Bind(new Dictionary<string, object>());

        Assert.False(result.Success);
        Assert.Equal("The following required fields are missing or empty: LocationId, ProjectId, CAPool", Assert.Single(result.Errors).ToString());
    }

    [Fact]
    public void Enabled_BlankValue_CountsAsMissing_SoTrue_BehaviourChangeProposed()
    {
        var result = Bind(Valid(("Enabled", "  ")));

        Assert.True(result.Success);
        Assert.True(result.Config!.Enabled);
    }

    [Theory]
    [InlineData("maybe")]
    [InlineData("enabled")]
    [InlineData("2")]
    public void Enabled_Malformed_RefusesTheConfigurationAndNamesTheSetting(string supplied)
    {
        // Strict binder, as the old parsing was strict (it threw). Not lenient: the old code never fell back on a bad Enabled.
        var result = Bind(Valid(("Enabled", supplied)));

        Assert.False(result.Success);
        Assert.Null(result.Config);
        Assert.Contains("Enabled", Assert.Single(result.Errors).ToString());
    }

    [Fact]
    public void Errors_AreListedTogether_BehaviourChangeProposed()
    {
        // Old: the first JsonException only. New: every problem found is in the one result.
        var result = Bind(new Dictionary<string, object> { ["Enabled"] = "maybe", ["ProjectId"] = "p" });

        Assert.False(result.Success);
        Assert.Contains("Enabled", string.Join("\n", result.Errors.Select(e => e.ToString())));
    }

    // ---- ServiceAccountKey (secret) -------------------------------------------------------------------------------------

    [Fact]
    public void ServiceAccountKey_Bound_VerbatimAndMaskedInLogText()
    {
        var result = Bind(Valid(("ServiceAccountKey", FakeKeyJson)));

        Assert.True(result.Success);
        Assert.Equal(FakeKeyJson, result.Config!.ServiceAccountKey);

        // The supported way to put the configuration in a log line (AGENTS rule 7).
        string logText = Redactor.LogSafe(result.Config);
        Assert.DoesNotContain(KeyMarker, logText);
        Assert.Contains("LocationId", logText);   // the rest of the configuration is still shown
        Assert.DoesNotContain(KeyMarker, Redactor.Redact($"config={FakeKeyJson}"));
        Assert.DoesNotContain(KeyMarker, AllText(result));
    }

    [Fact]
    public void ServiceAccountKey_Missing_DefaultsToNothing_SoAdcIsUsed()
    {
        var result = Bind(Valid());

        Assert.True(result.Success);
        Assert.True(string.IsNullOrEmpty(result.Config!.ServiceAccountKey));
    }

    [Fact]
    public void ServiceAccountKey_Blank_CountsAsNotSupplied()
    {
        // Old: "" was kept and GCPCASClient treated it like null (string.IsNullOrEmpty). Whitespace is the only change.
        var result = Bind(Valid(("ServiceAccountKey", "  ")));

        Assert.True(result.Success);
        Assert.True(string.IsNullOrWhiteSpace(result.Config!.ServiceAccountKey));
    }

    [Theory]
    [InlineData("env:SOME_VARIABLE")]
    [InlineData("file:/some/path")]
    public void ServiceAccountKey_TextThatLooksLikeAReference_IsTakenAsTheValue(string supplied)
    {
        // Sources = Literal: no reference forms, so the value is used exactly as given (as before). Google rejects it later.
        var result = Bind(Valid(("ServiceAccountKey", supplied)));

        Assert.True(result.Success);
        Assert.Equal(supplied, result.Config!.ServiceAccountKey);
    }

    [Fact]
    public void ServiceAccountKey_NeverAppearsInErrorsOrExceptionMessages()
    {
        // A refused configuration that also carries the key: binder errors and the exception from Require().
        var data = new Dictionary<string, object> { ["Enabled"] = "maybe", ["ServiceAccountKey"] = FakeKeyJson };
        var result = Bind(data);
        Assert.False(result.Success);
        Assert.DoesNotContain(KeyMarker, AllText(result));
        var required = Assert.ThrowsAny<Exception>(() => result.Require());
        Assert.DoesNotContain(KeyMarker, required.ToString());

        // The plugin's own exception, with the key present and required fields missing.
        var plugin = new GCPCASCAPlugin(new RecordingClient());
        var ex = Assert.Throws<ArgumentException>(() => plugin.Initialize(new Provider(new Dictionary<string, object> { ["ServiceAccountKey"] = FakeKeyJson }), null!));
        Assert.DoesNotContain(KeyMarker, ex.ToString());
        Assert.Equal("The following required fields are missing or empty: LocationId, ProjectId, CAPool", ex.Message);
    }

    // ---- Which settings are offered -------------------------------------------------------------------------------------

    [Fact]
    public void TheSixSettingsTheGatewayHasAlwaysSeen_InTheOldOrder_ThenSubjectSkipPattern()
    {
        Assert.Equal(7, SettingSchema.For<GCPCASConfig>().Count());

        // The annotation members are read by their serialized names (Name, Hidden): the XML documentation does not list
        // ConfigAnnotation's members (see "Toolkit gaps" in the stage M2 report).
        var annotations = SettingSchema.Annotations(typeof(GCPCASConfig)).Select(a => JsonSerializer.SerializeToElement(a, a.GetType())).ToList();
        Assert.Equal(new[] { "LocationId", "ProjectId", "CAPool", "CAId", "Enabled", "ServiceAccountKey", "SubjectSkipPattern" }, annotations.Select(a => a.GetProperty("Name").GetString()).ToArray());
        Assert.Equal(new[] { false, false, false, false, false, true, false }, annotations.Select(a => a.GetProperty("Hidden").GetBoolean()).ToArray());
    }

    [Fact]
    public void SettingsThePluginNeverOffered_AreIgnoredLikeAnyUnknownKey()
    {
        var result = Bind(Valid(("PageSize", "5"), ("TraceHttp", "true"), ("SyncFilterDays", "3")));

        Assert.True(result.Success);
        Assert.Contains("PageSize", AllText(result));   // a notice says it was ignored
    }

    // ---- Initialize / ValidateCAConnectionInfo behaviour that must not move -----------------------------------------------

    [Fact]
    public void Initialize_DisabledCa_BuildsNoClientAndValidatesNothing()
    {
        // Until the M8 fixes this counted Enable()/Disable() calls on an injected client; the client has no enabled flag
        // any more, so "builds no client" is counted at the factory instead.
        int built = 0;
        var client = new RecordingClient();
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => { built++; return client; } };

        // Required fields empty, but disabled: no exception, no client, nothing validated.
        plugin.Initialize(new Provider(new Dictionary<string, object> { ["Enabled"] = false }), null!);

        Assert.Equal(0, built);
        Assert.Equal(0, client.ValidateCalls);
    }

    [Fact]
    public async Task Initialize_EnabledCa_UsesTheInjectedClient()
    {
        // Until the M8 fixes this was ..._UsesTheInjectedClientAndEnablesIt and counted Enable(), which no longer exists.
        var client = new RecordingClient();
        IAnyCAPlugin plugin = new GCPCASCAPlugin(client);

        plugin.Initialize(new Provider(Valid()), null!);
        await plugin.Ping();

        Assert.Equal(1, client.ValidateCalls);
    }

    [Fact]
    public void Initialize_EnabledCa_MissingRequired_ThrowsArgumentExceptionWithTheOldMessage()
    {
        var plugin = new GCPCASCAPlugin(new RecordingClient());
        var data = Valid();
        data.Remove("ProjectId");
        data["CAPool"] = "";

        var ex = Assert.Throws<ArgumentException>(() => plugin.Initialize(new Provider(data), null!));

        Assert.Equal("The following required fields are missing or empty: ProjectId, CAPool", ex.Message);
    }

    [Fact]
    public void Initialize_MissingEnabled_IsEnabled_Decided()
    {
        int built = 0;
        var plugin = new GCPCASCAPlugin { ClientFactory = _ => { built++; return new RecordingClient(); } };
        var data = Valid();
        data.Remove("Enabled");

        plugin.Initialize(new Provider(data), null!);

        Assert.Equal(1, built);   // old code: bound false, so no client was built (counted with Enable() until the M8 fixes)
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_DisabledCa_Validates()
    {
        var client = new RecordingClient();
        var plugin = new GCPCASCAPlugin(client);

        await plugin.ValidateCAConnectionInfo(new Dictionary<string, object> { ["Enabled"] = false });

        Assert.Equal(0, client.ValidateCalls);   // Ping skips a disabled CA
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_EnabledCa_PingsThroughTheInjectedClient()
    {
        var client = new RecordingClient();
        var plugin = new GCPCASCAPlugin(client);

        await plugin.ValidateCAConnectionInfo(Valid());

        Assert.Equal(1, client.ValidateCalls);
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_EnabledCa_MissingRequired_FaultsTheReturnedTask()
    {
        // Changed in M5 run 1 (Decided 2026-12-03, baseline 14): the base class returns a faulted task with
        // CaConfigurationException instead of throwing ArgumentException before a task exists (D22).
        var plugin = new GCPCASCAPlugin(new RecordingClient());

        Task returned = plugin.ValidateCAConnectionInfo(new Dictionary<string, object>());

        var ex = await Assert.ThrowsAsync<Keyfactor.CAPlugin.Toolkit.Abstractions.CaConfigurationException>(() => returned);
        Assert.Contains("LocationId", ex.Message);
    }

    [Fact]
    public void Initialize_MalformedEnabled_Throws()
    {
        var plugin = new GCPCASCAPlugin(new RecordingClient());

        var ex = Assert.Throws<ArgumentException>(() => plugin.Initialize(new Provider(Valid(("Enabled", "maybe"))), null!));

        Assert.Contains("Enabled", ex.Message);
    }

    // ---- What the Gateway is shown ------------------------------------------------------------------------------------

    [Fact]
    public void GetCAConnectorAnnotations_IsUnchanged()
    {
        var annotations = new GCPCASCAPlugin(new RecordingClient()).GetCAConnectorAnnotations();

        Assert.Equal(new[] { "LocationId", "ProjectId", "CAPool", "CAId", "Enabled", "ServiceAccountKey", "SubjectSkipPattern" }, annotations.Keys.ToArray());
        AssertAnnotation(annotations["LocationId"], GCPCASPluginConfig.ConfigDescriptions.LocationId, false, "", "String");
        AssertAnnotation(annotations["ProjectId"], GCPCASPluginConfig.ConfigDescriptions.ProjectId, false, "", "String");
        AssertAnnotation(annotations["CAPool"], GCPCASPluginConfig.ConfigDescriptions.CAPool, false, "", "String");
        AssertAnnotation(annotations["CAId"], GCPCASPluginConfig.ConfigDescriptions.CAId, false, "", "String");
        AssertAnnotation(annotations["Enabled"], GCPCASPluginConfig.ConfigDescriptions.Enabled, false, true, "Boolean");
        AssertAnnotation(annotations["ServiceAccountKey"], GCPCASPluginConfig.ConfigDescriptions.ServiceAccountKey, true, "", "Secret");
    }

    [Fact]
    public void GetTemplateParameterAnnotations_IsUnchanged()
    {
        var annotations = new GCPCASCAPlugin(new RecordingClient()).GetTemplateParameterAnnotations();

        var entry = Assert.Single(annotations);
        Assert.Equal("CertificateLifetimeDays", entry.Key);
        Assert.Equal("Number", entry.Value.Type);
        Assert.Equal(365, entry.Value.DefaultValue);
        Assert.False(entry.Value.Hidden);
        Assert.Equal(
            "The desired lifetime, in days, of the issued certificate. Used by GCP to create the `not_before_time` and `not_after_time` fields in the signed X.509 certificate. If the lifetime extends past the life of any CA in the issuing chain, this value will be truncated. Additionally, if the lifetime extends past the CA Pool's Maximum Lifetime, this value will be truncated accordingly. The default value is 365 days.",
            entry.Value.Comments);
    }

    private static void AssertAnnotation(PropertyConfigInfo actual, string comments, bool hidden, object defaultValue, string type)
    {
        Assert.Equal(comments, actual.Comments);
        Assert.Equal(hidden, actual.Hidden);
        Assert.Equal(defaultValue, actual.DefaultValue);
        Assert.Equal(type, actual.Type);
    }

    // ---- test doubles -------------------------------------------------------------------------------------------------

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    private sealed class RecordingClient : IGCPCASClient
    {
        public int EnableCalls, DisableCalls, ValidateCalls;
        public Task ValidateConnection(CancellationToken cancelToken) { ValidateCalls++; return Task.CompletedTask; }
        public Task Enable() { EnableCalls++; return Task.CompletedTask; }
        public Task Disable() { DisableCalls++; return Task.CompletedTask; }
        public bool IsEnabled() => true;
        public Task<List<string>> GetTemplates(CancellationToken cancelToken) => Task.FromResult(new List<string>());
        public Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null) => throw new NotSupportedException();
        public Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken) => throw new NotSupportedException();
    }
}
