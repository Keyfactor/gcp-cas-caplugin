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

using Keyfactor.Logging;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Keyfactor.Extensions.CAPlugin.GCPCASTests.Conformance;

/// <summary>
/// Lets a test capture what <c>GCPCASClient</c> and the plugin class log. Both take their logger from the static
/// <see cref="LogHandler"/> when they are constructed, so the logger the suite hands the plugin would not reach them by
/// itself, and the suite's check that no secret is logged would not see their lines. The shape is the one the sibling
/// plugin <c>cscglobal-caplugin</c> uses.
/// </summary>
/// <remarks>
/// <see cref="LogHandler.Factory"/> is one per process and the other tests of this assembly set it themselves (and cannot
/// put the earlier one back, it has no getter). So <see cref="Capture"/> installs this factory every time it is called, not
/// once. On a thread that is not inside <see cref="Capture"/> it hands out loggers that write nothing.
/// </remarks>
internal sealed class ConformanceLogging : ILoggerFactory
{
    private static readonly ConformanceLogging Instance = new();

    [ThreadStatic] private static ILogger? _capturing;

    private ConformanceLogging()
    {
    }

    /// <summary>The logger of the capture this thread is in, or null.</summary>
    public static ILogger? Current => _capturing;

    /// <summary>Until the result is disposed, objects constructed on this thread log to <paramref name="logger"/>.</summary>
    public static IDisposable Capture(ILogger logger)
    {
        LogHandler.Factory = Instance;
        ILogger? before = _capturing;
        _capturing = logger;
        return new Restore(before);
    }

    public ILogger CreateLogger(string categoryName) => _capturing ?? NullLogger.Instance;

    public void AddProvider(ILoggerProvider provider)
    {
    }

    public void Dispose()
    {
    }

    private sealed class Restore : IDisposable
    {
        private readonly ILogger? _before;

        public Restore(ILogger? before)
        {
            _before = before;
        }

        public void Dispose()
        {
            _capturing = _before;
        }
    }
}
