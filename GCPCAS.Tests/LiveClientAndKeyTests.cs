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
using Google.Cloud.Security.PrivateCA.V1;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.GCPCAS;
using Keyfactor.Extensions.CAPlugin.GCPCAS.Client;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests;

/// <summary>
/// The fixes made after the M8 review (baseline "M8 fixes"): F3, a service account key Google cannot use is reported
/// without Google's text, which can quote the key; F4, one live client per configuration, built again by the next
/// operation when building it failed.
/// </summary>
public class LiveClientAndKeyTests
{
    // Not a credential: a made-up marker that must never be echoed.
    private const string Marker = "ZZ-NOT-A-KEY-MARKER-4455667788-ZZ";

    // ---- F3: the key is never quoted -------------------------------------------------------------------------------------

    [Theory]
    [InlineData("{\"type\":\"" + Marker + "\"}")]                                                   // Google: "Unrecognized credential type <type>"
    [InlineData("{\"type\":\"service_account\",\"private_key\":\"" + Marker + "\",\"client_email\":\"x@example.com\"}")]
    [InlineData(Marker + " not json at all")]
    public void AKeyGoogleCannotUse_IsReportedWithoutGooglesText_AndWithoutAnInnerException(string key)
    {
        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(
            () => new GCPCASClient("loc", "proj", "pool", "", key));

        Assert.DoesNotContain(Marker, ex.ToString());
        Assert.Null(ex.InnerException);
        Assert.StartsWith("The ServiceAccountKey could not be used as a Google credential (", ex.Message);
    }

    [Fact]
    public async Task AKeyGoogleCannotUse_NeitherInitializeNorPingNorValidate_QuotesIt_InTheExceptionOrTheLog()
    {
        var provider = new CapturingProvider();
        LogHandler.Factory = LoggerFactory.Create(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(provider));
        var texts = new List<string>();
        try
        {
            IAnyCAPlugin plugin = new GCPCASCAPlugin();   // the real client factory
            Dictionary<string, object> data = Data();
            data["ServiceAccountKey"] = "{\"type\":\"" + Marker + "\"}";

            texts.Add(Record.Exception(() => plugin.Initialize(new Provider(data), null!))?.ToString() ?? "");
            texts.Add((await Record.ExceptionAsync(() => plugin.Ping()))?.ToString() ?? "");
            texts.Add((await Record.ExceptionAsync(() => plugin.ValidateCAConnectionInfo(data)))?.ToString() ?? "");
        }
        finally
        {
            LogHandler.Factory = LoggerFactory.Create(_ => { });
        }

        Assert.All(texts, t => Assert.Contains("The ServiceAccountKey could not be used as a Google credential", t));
        Assert.All(texts, t => Assert.DoesNotContain(Marker, t));
        Assert.DoesNotContain(Marker, string.Join(Environment.NewLine, provider.Lines));
    }

    // ---- F4: one live client per configuration ----------------------------------------------------------------------------

    [Fact]
    public async Task OneClientPerConfiguration_InitializeBuildsIt_AndEveryOperationUsesIt()
    {
        var client = new CountingClient();
        int built = 0;
        IAnyCAPlugin plugin = new GCPCASCAPlugin { ClientFactory = _ => { built++; return client; } };

        plugin.Initialize(new Provider(Data()), null!);
        await plugin.Ping();
        await plugin.Ping();
        await plugin.GetSingleRecord("id-1");
        await plugin.Revoke("id-1", "00", 1);

        Assert.Equal(1, built);
        Assert.Equal(2, client.ValidateCalls);
    }

    [Fact]
    public async Task ABuildThatFailedAtInitialize_IsTriedAgainByTheNextOperation_AndThenKept()
    {
        // Before the fix the plugin built a new client for every operation after such a failure and never enabled it, so
        // each operation failed with "GCPCASClient is disabled" (review finding F4).
        var failure = new InvalidOperationException("credentials not available yet");
        var client = new CountingClient();
        int built = 0;
        IAnyCAPlugin plugin = new GCPCASCAPlugin
        {
            ClientFactory = _ => { built++; if (built == 1) throw failure; return client; },
        };

        InvalidOperationException thrown = Assert.Throws<InvalidOperationException>(() => plugin.Initialize(new Provider(Data()), null!));
        Assert.Same(failure, thrown);   // Initialize still throws what building the client threw

        await plugin.Ping();
        await plugin.Ping();

        Assert.Equal(2, built);
        Assert.Equal(2, client.ValidateCalls);
    }

    [Fact]
    public async Task AClientBuiltForAnEarlierConfiguration_IsNotUsedAfterInitializeWithANewOne_EvenWhenTheNewBuildFails()
    {
        var first = new CountingClient();
        var second = new CountingClient();
        int built = 0;
        IAnyCAPlugin plugin = new GCPCASCAPlugin
        {
            ClientFactory = _ =>
            {
                built++;
                return built switch
                {
                    1 => first,
                    2 => throw new InvalidOperationException("the new settings cannot be used"),
                    _ => second,
                };
            },
        };
        plugin.Initialize(new Provider(Data()), null!);

        Dictionary<string, object> changed = Data();
        changed["CAPool"] = "another-pool";
        Assert.Throws<InvalidOperationException>(() => plugin.Initialize(new Provider(changed), null!));
        await plugin.Ping();

        Assert.Equal(0, first.ValidateCalls);
        Assert.Equal(1, second.ValidateCalls);
        Assert.Equal(3, built);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------

    private static Dictionary<string, object> Data() => new()
    {
        ["LocationId"] = "loc", ["ProjectId"] = "proj", ["CAPool"] = "pool", ["CAId"] = "", ["Enabled"] = true,
    };

    private sealed class Provider : IAnyCAPluginConfigProvider
    {
        public Provider(Dictionary<string, object> data) => CAConnectionData = data;
        public Dictionary<string, object> CAConnectionData { get; set; }
    }

    private sealed class CountingClient : IGCPCASClient
    {
        public int ValidateCalls;
        public Task ValidateConnection(CancellationToken cancelToken) { Interlocked.Increment(ref ValidateCalls); return Task.CompletedTask; }
        public Task<List<string>> GetTemplates(CancellationToken cancelToken) => Task.FromResult(new List<string> { "Default" });
        public Task<AnyCAPluginCertificate> DownloadCertificate(string certificateId, CancellationToken cancelToken) =>
            Task.FromResult(new AnyCAPluginCertificate { CARequestID = certificateId, Certificate = "", Status = 40, ProductID = "Default" });
        public Task<int> DownloadAllIssuedCertificates(BlockingCollection<AnyCAPluginCertificate> certificatesBuffer, CancellationToken cancelToken, DateTime? issuedAfter = null) => throw new NotSupportedException();
        public Task<EnrollmentResult> Enroll(ICreateCertificateRequestBuilder certificateRequestBuilder, CancellationToken cancelToken) => throw new NotSupportedException();
        public Task RevokeCertificate(string certificateId, RevocationReason reason, CancellationToken cancelToken) => Task.CompletedTask;
    }

    private sealed class CapturingProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => new Capturing(Lines);
        public void Dispose() { }

        private sealed class Capturing : ILogger
        {
            private readonly ConcurrentQueue<string> _lines;
            public Capturing(ConcurrentQueue<string> lines) => _lines = lines;
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => _lines.Enqueue(formatter(state, exception) + (exception == null ? "" : " " + exception));
        }
    }
}
