# Instructions for coding agents

This repository is an existing AnyCA Gateway REST plugin that is in use. It is being moved onto the AnyCA plugin toolkit
(`Keyfactor.CAPlugin.Toolkit.*` packages) in steps. After every step the plugin must still build, pass its tests and behave
as it did, except where a change of behaviour has been agreed and written down.

The person you are working with drives the work in stages from [MIGRATION-PROMPTS.md](MIGRATION-PROMPTS.md). Do one stage at
a time and stop when it is done.

## The two documents you work from

| File | What it is |
|---|---|
| `docs/migration-baseline.md` | What the plugin does today, read from its code and tests, and the list of agreed changes. Written in stage M0. It is the reference for "behaves as it did" |
| `MIGRATION-PROMPTS.md` | The stages |

## Rules

These are not negotiable. If one of them blocks you, stop and say so; do not work around it.

1. **Keep what operators and stored data depend on.** Unless `docs/migration-baseline.md` records the change as Decided:
   - the name of every CA connection setting and every enrollment (template) parameter keeps binding. To rename one, keep
     the old name as an alias;
   - every product id the plugin offers today, and every older name it accepts, is still accepted;
   - every request id already stored by a Gateway can still be read, and a record is still reported under the id it was
     stored under;
   - the requests sent to the CA (paths, fields, values) do not change.
2. **The existing tests are the safety net.** Do not delete, skip or weaken a test to make a stage pass. A test may be
   removed only when the thing it tested no longer exists (for example a private helper replaced by the toolkit), and then
   you list each removed test and what now covers that behaviour. A test that fails because behaviour changed is a
   finding: report it, do not edit the expectation, unless the baseline records that change as Decided.
3. **Do not change behaviour silently.** If the toolkit does something differently from the old code (a different status
   for a failure, a refusal where there was none, a different log line an operator may rely on), say so in your report and
   add it to "Behaviour changes" in the baseline as Proposed. The person decides.
   The toolkit's defaults are themselves behaviour changes when the old code did otherwise: https enforced, retries of
   GET and PUT, a read before a revoke, null fields left out of JSON, status words matched without regard to case. Each
   one is Proposed until the person decides; where the toolkit has a switch, keep the old behaviour until then.
4. **Do not fix defects in passing.** A defect you find goes in the baseline's defect list. Fix it only in the stage that
   covers it, or when asked.
5. **Never weaken a check.** Do not suppress a warning with `#pragma`, `NoWarn` or an attribute. Do not edit workflows in
   `.github/` or tool scripts unless the stage says so.
6. **Never handle a real credential.** Do not ask for one, and do not write one into code, tests, docs, commit messages or
   this conversation. If you find something that looks like a real credential, key or token in the repository or its
   history, stop and report where it is without repeating the value.
7. **Never log a secret or a CSR.** A setting marked `Secret` must not reach a logger. Use `Redactor.LogSafe(config)` for a
   configuration object and `Redactor.Csr(csr)` for a request. When you move code that logs a request or response body,
   check what the body can contain.
8. **Use the toolkit, not raw building blocks, in code you touch.** The table below says what to use. Code a stage does
   not cover stays as it is.
9. **Do not invent the toolkit's API.** Before using a toolkit type or member, read its documentation (see "Finding the
   toolkit's API"). If something you need does not exist, say so; do not write a private copy.
10. **Do not invent the CA's behaviour.** The old code and its tests are the evidence for what the CA does. Where they do
    not show it, record an open question.
11. **No blocking on async code in code you touch.** No `.Result`, `.Wait()` or `GetAwaiter().GetResult()`. Pass the
    `CancellationToken` on.
12. **No new package, version change or package source without asking**, beyond what the stage names.
13. **Do not commit, push, or switch branches.** The person does that after reviewing each stage.

## What to use

| You need | Use |
|---|---|
| Settings | a class deriving from `PluginConfigBase` with `[Setting]` on each property; `Aliases` for an old name |
| A shared setting from `PluginConfigBase` the plugin names differently, defaults differently, shows as another type, or never offered | `[SettingOverride(nameof(PageSize), Name = ..., Default = ..., AnnotationType = ..., Remove = ...)]` on the settings class |
| Keeping a malformed value from refusing the whole configuration, as the old parsing did | `new ConfigBinder { Lenient = true }`; from stage M5, override `LenientSettings` on the plugin class |
| Setting names that were always read in exact case | from stage M5, override `CaseSensitiveSettings` on the plugin class |
| Knowing which values the binder refused or what it warned about | from stage M5, override `OnBound`; build clients in `OnConfigured` |
| A credential sent as a header (an API key, a fixed bearer token) | `HeaderAuthenticator`, or `HeaderAuthenticator.Bearer(token)`; both refuse a line break or other control character in the value, with a message that does not repeat it. Do not build the header with `AuthenticationHeaderValue.Parse`: its error text repeats the token |
| A status message that already carries the plugin's own summary | override `AppendEnrollSummary` to return false |
| The CSR text exactly as the Gateway sent it, or whether the Gateway left renew or reissue to the plugin | `EnrollContext.CsrText`, `EnrollContext.RequestedKind` |
| A revocation without a record read first, as the old code did | override `GuardRevocations` to return false |
| No key rule before the CA is called, as the old code had none | override `KeyPolicy` to return `new KeyPolicy()` |
| The order settings are listed in, when operators are used to one | `[SettingOrder("First", "Second", ...)]` on the settings class |
| A default shown to the Gateway that differs from the one bound | `SettingOverride(..., AnnotationDefault = "5")`; `Default = ""` shows an empty default |
| Knowing which values a lenient binder ignored | `BindResult.Refused` |
| Keys that must match the setting's name in exact case | `new ConfigBinder { CaseSensitiveKeys = true }` |
| Settings other plugins share | `[SettingGroup]` with `RequesterFields`, `OrganizationFields`, `ValidityFields`, `RenewalFields` |
| An HTTP client | `HttpClientBuilder.Build(options, logger, handler)` |
| JSON calls | `JsonApiClient`; it throws `CaApiException` with a redacted excerpt |
| An API key or token header | `HeaderAuthenticator`; `BearerAuthenticator` for a token that is refreshed |
| More than one credential on each request | `CompositeAuthenticator(first, second)` |
| A call that must not be sent twice (an order, a renewal) | `JsonApiClient.SendAsync(new ApiRequest(method, path, operation) { Retry = false })` |
| A body the plugin serialized itself, to keep null fields or exact text, or an empty body | `ApiRequest.RawBody` (and `RawContentType`) |
| No User-Agent header | `HttpOptions.UserAgent = null` |
| Typed JSON | `ApiJson.Deserialize<T>`, `ApiJson.Serialize` |
| The CA's status words | a `StatusMap` (ignores case and surrounding blanks; an unknown word or null gives `Default`) |
| A Gateway status number the plugin has always reported that `CertStatus` does not give, such as two numbers for two kinds of waiting | `GatewayStatusCode` on `CaCertificateRecord` and `EnrollOutcome`, with `Status` still set |
| Revocation reasons | a `RevocationReasonMap<T>` |
| A request id of several parts, or an old id format | `CaRequestId`, with an adapter such as `FixedWidthRequestIdAdapter` for ids already stored |
| A certificate, chain or bundle in any order | `CertificateChain.Parse`; `CertificateChain.TryParse` where the old code reported "no certificate" instead of failing; `skipUnreadableBlocks: true` only where the old code kept the good certificate beside a damaged block |
| Step-by-step flow logging | the toolkit's `Flow`, from `FlowLogger.Begin` (the base class starts one for every hook): `Step`, timed `Step`/`StepAsync`, `FailStep`, `Skip`, `Branch` |
| The step-by-step summary shown to a requester or operator | `Flow.DetailedSummary()` for text with line breaks, `Flow.SummaryEntries()` for a list such as the enrollment context |
| The renew-or-reissue decision | `RenewalPolicy.Decide`, from an override of `ResolveRenewOrReissue`; override `ResolveRenewOrReissueAsync` when the decision needs a call to the CA or the Gateway |
| Information for the requester beside the status message (validation records, steps) | `EnrollOutcome.WithContext(entries)`; it reaches Command as the enrollment context |
| Template parameters the plugin did not declare, and the previous certificate's serial | `ctx.ProductParameters` |
| An order that takes time | `PendingOrders.WaitForIssuanceAsync`, called as `ctx.WaitForIssuanceAsync(...)` |
| Certificates in tests | `FakeCa`, `CertificateFixtures`, `CsrFactory` |
| A fake network in tests | `ScriptedHandler`, `PlaybackHandler` |

## The hooks (from stage M5 on)

The plugin class derives from `CAPluginBase<TConfig>` and overrides hooks; the base class calls them.

| Hook | Called when | Return or throw |
|---|---|---|
| `ValidateAsync(config, ct)` | An operator saves or tests the CA settings | Return, or throw |
| `PingAsync(config, ct)` | Health check | Return, or throw |
| `EnrollNewAsync(ctx, ct)` | A new certificate is requested | `EnrollOutcome.Issued`, `.Pending` or `.Failed` |
| `RenewAsync(ctx, ct)`, `ReissueAsync(ctx, ct)` | A renewal or reissue | The same |
| `GetRecordAsync(config, id, ct)` | One record is looked up | The record, or `null` |
| `RevokeAsync(config, id, hexSerial, reason, ct)` | A revocation that passed the guard | Return on success |
| `ListCertificatesAsync(config, context, ct)` | A synchronization run | `IAsyncEnumerable<CaCertificateRecord>` |

Before a hook runs the base class has bound and validated the configuration, checked the plugin is enabled, resolved the
enrollment kind, parsed and verified the CSR, and (for revoke) read the record. Delete the old code that did those things;
do not repeat them. Throw `CaBusinessException` for something the requester must be told; let every other exception
propagate with its inner exception.

## Finding the toolkit's API

The toolkit's source is not in this repository. Its packages ship XML documentation in the NuGet package folder, which is
outside the repository; reading it is expected and allowed:

```
~/.nuget/packages/keyfactor.caplugin.toolkit.<name>/<version>/lib/net8.0/Keyfactor.CAPlugin.Toolkit.<Name>.xml
```

The packages are `abstractions`, `config`, `logging`, `http`, `pki`, `sync`, `core`, `gateway`, `manifest`, `testing`,
`testing.gateway` and `conformance`. Use the version pinned in `Directory.Packages.props`, or the one the stage's prompt
names before that file exists. Search those files before you use a type or member. Where the XML does not describe a
member, say so in your report; that is a gap in the toolkit, and the person wants to know.

## When to stop and ask

- Keeping rule 1 and finishing the stage cannot both be done.
- A test fails and you cannot tell whether the old behaviour or the new one is right.
- The toolkit lacks something the plugin needs.
- The work needs a credential, a call to the real CA, or a package the stage did not name.

## Done means

- `dotnet build` has no new warnings and `dotnet test` passes, and you ran both (in a stage that changes no code, `dotnet test`
  alone, to show nothing moved).
- Your report gives: files changed; tests added, changed and removed, with the count before and after; every behaviour
  difference; every defect found; every place the toolkit or these instructions were unclear or missing; and the final
  lines of each command's output.
- You say plainly what is untested. Nothing here proves the plugin still works against the real CA.
