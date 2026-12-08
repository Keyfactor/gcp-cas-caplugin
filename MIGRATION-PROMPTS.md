# Moving an existing plugin onto the toolkit with a coding agent

These prompts take a plugin that already works and move it onto the toolkit one step at a time. After each stage the
plugin builds, its tests pass and it behaves as before, so you can stop after any stage and ship.

[AGENTS.md](AGENTS.md) holds the standing rules. Copy both files to the root of the plugin repository.

## Before you start

1. **Branch.** Work on a branch of its own, from the branch you release from.
2. **Check the starting point.** `dotnet build` and `dotnet test` must pass before stage M0. If they do not, fix that
   first and separately; a migration cannot tell its own breakage from breakage that was already there.
3. **Note the test count.** It is the number every later stage is compared against.
4. **Package feed.** Stage M1 adds a `nuget.config`. Your machine needs a login for the Keyfactor feed.
5. **Commit after each stage,** so every stage is one reviewable change you can undo.

## How to use the prompts

- Run them in order, one per stage, each in a fresh session. Review the result before the next one.
- Replace the text in `<angle brackets>`.
- Never paste a real credential into a prompt.
- If the agent proposes deleting a test, changing an expected value or silencing a warning to get past a failure, say
  no until you understand why it failed. The failure is the finding.

## Stage M0: write down what the plugin does today (no code)

Everything later is checked against this document. Have someone who knows the plugin review it.

```text
Read AGENTS.md. Do not write or change any code in this stage. Read the plugin's source and tests and write
docs/migration-baseline.md, giving file and line for every statement, with:

1. Build: target frameworks, package references and versions, anything machine-specific in the project files.
2. CA connection settings: each name exactly as the Gateway sees it, type, default, whether it is a secret, how it is
   parsed, and what happens when it is missing or malformed.
3. Enrollment (template) parameters: each name exactly, default, and where it is used.
4. Product ids offered, and older names accepted.
5. The request id: its format, how it is built at enrollment, how it is parsed everywhere it is read, and what
   synchronization reports.
6. One section per plugin operation (initialize, validate connection, validate product, ping, enroll new, renew,
   reissue, the renew-or-reissue decision, get single record, revoke, synchronize): the CA calls made in order, with
   method, path and fields; what is returned to the Gateway for each outcome, including the status code and message; and
   what happens on each kind of failure (returned as failed, thrown, swallowed).
7. Every status word the CA returns and the Gateway status it becomes, including what an unknown word does.
8. Revocation reasons: how each Gateway reason is sent to the CA.
9. HTTP: how the client is built, authentication, retries, timeouts, paging, and what is logged at each level.
10. Logging: everything logged that could contain a secret, a CSR or a certificate request body.
11. Tests: the projects, the count, what they cover, how the CA is faked, and what is not covered.
12. Defects and risks: things that look wrong (blocking calls, swallowed errors, lost inner exceptions, parsing that can
    fail). List them; do not fix them.
13. A table "Toolkit mapping": for each piece above, the toolkit type that replaces it, read from the toolkit's XML
    documentation, and anything the plugin does that the toolkit has no place for.
14. "Behaviour changes": empty for now, with the columns What, Old, New, Status (Proposed or Decided), Date.
15. Open questions.
```

Review `docs/migration-baseline.md`. Decide which listed defects are to be fixed during the migration and record each
under "Behaviour changes" as Decided. Commit.

## Stage M1: packages and build

```text
Read AGENTS.md and docs/migration-baseline.md. Add nuget.config and Directory.Packages.props as the toolkit expects
(central package versions; the Keyfactor.CAPlugin.Toolkit.* packages at <version>, all at the same version). Set the
target frameworks to <frameworks>. Remove anything machine-specific from the project files. Reference only the toolkit
packages this stage uses. Replace the plugin's own flow logger with the toolkit's, keeping the same steps and the same
text in results shown to requesters. Change nothing else. Run dotnet build and dotnet test.
```

## Stage M2: settings

```text
Read AGENTS.md and docs/migration-baseline.md. Move the CA connection settings into one class deriving from
PluginConfigBase, with [Setting] on each property: same names (or the old name as an alias), same defaults, secrets
marked, and a description an operator can act on. Replace the hand-written parsing in Initialize and the hand-written
connection validation with the toolkit's binder. Use SettingOverride for the settings PluginConfigBase brings along:
rename the ones the plugin already has under another name, keep its defaults and the types it shows, and remove the ones
it never offered. Where the old code accepted a malformed value and fell back to a default, bind leniently so it still
does, and list each remaining difference as a proposed behaviour change. Compare what GetCAConnectorAnnotations returns
before and after, field by field. Add a test per setting for: bound, defaulted, and malformed. Run dotnet build and
dotnet test.
```

## Stage M3: the HTTP client

```text
Read AGENTS.md and docs/migration-baseline.md. Rebuild the CA client on HttpClientBuilder and JsonApiClient: same
paths, same fields, same headers, async all the way with a CancellationToken, no hand-written retry and no blocking
wait. Switch retries off (ApiRequest.Retry = false) for every call that creates or changes something at the CA unless
the baseline says the CA treats a repeat as harmless. Send bodies the old code serialized itself as ApiRequest.RawBody
so the bytes do not change. Compare the bytes on the wire before and after for each call and say how you did it. Keep the client's interface where the tests depend on it, changing it only as far as async needs. Check each log
line that prints a request or response body against rule 7. Compare the retry behaviour with the baseline and list every
difference. Run dotnet build and dotnet test.
```

## Stage M4: statuses, request ids and certificate parsing

```text
Read AGENTS.md and docs/migration-baseline.md. Replace the status switch statements with a StatusMap that gives the
same result for every word in the baseline's table. Replace the request-id string handling with CaRequestId, with an
adapter that reads every id format the baseline lists, so ids already stored keep working; add a test for each format.
Replace the plugin's own certificate and chain parsing with CertificateChain.Parse, and add tests that feed it the
same inputs the old tests used. Run dotnet build and dotnet test.
```

## Stage M5: the base class, one operation at a time

Run this once per line, in order: connection validation and ping; get single record; revoke; synchronize; new
enrollment; renew, reissue and the decision between them; product validation and the annotations.

```text
Read AGENTS.md and docs/migration-baseline.md. Move <one item from the list> into its CAPluginBase hook. <First run
only: make the plugin class derive from CAPluginBase with the settings class from M2, keeping the operations not yet
moved working.> Delete the try/catch, the enabled check and the entry and exit logging the base class now does. For each
outcome in the baseline's section on this operation, say whether the Gateway now receives the same status and message;
list every difference as a proposed behaviour change. Do not move another operation. Run dotnet build and dotnet test.
```

## Stage M6: the conformance suite

```text
Read AGENTS.md and docs/migration-baseline.md. Add the toolkit's conformance test class for this plugin, with a fake CA
that answers the same calls the client makes and signs real certificates through FakeCa. Tell the suite what kind of
plugin this is with its options, each only where the baseline says so: IssuesAtEnrollment and CompleteIssuanceAsync for a
CA that answers pending and issues later, InvalidSetting, UnknownRecordId, ReportsUnknownRecordAsBusinessError,
AppendsEnrollSummary, RefusesWeakKeys, UsesRevocationGuard, MatrixEnrollsWithoutProduct, MatrixRenewsAndReissues. Say
which options you set and why. Keep the existing tests. Every
conformance failure is a finding: report each with what the plugin does and what the suite expects, and fix only those
the baseline records as Decided. Do not skip or edit a conformance test. Run dotnet test.
```

## Stage M7: generated manifest, documentation and checks

```text
Read AGENTS.md and docs/migration-baseline.md. Replace the hand-kept manifest.json, configuration reference and README
settings table with the ones generated from the settings class, add compatibility.json, and add the toolkit's
repository checks. The generator is the caplugin-manifest tool (dotnet tool, package Keyfactor.CAPlugin.Toolkit.Manifest;
run it with --help); the build target, tools/generate-manifests and tools/ci-checks.sh come from the toolkit's template
package. If README.md is written by Keyfactor's doctool, do not pass --readme, and pass --reference
docsource/reference/configuration.md so a hand-written docsource/configuration.md is kept. List accepted findings of
ci-checks.sh in tools/ci-checks.allow, each with its reason, and only after a person has looked at them. Compare the generated manifest with the old one field by field and list every difference. Update
CHANGELOG.md with every Decided behaviour change. Do not change the repository's existing release workflow. Run the
generator, dotnet test, and the manifest check.
```

## Stage M8: review

Use a fresh session.

```text
Read AGENTS.md and docs/migration-baseline.md. Review the branch against <the branch it started from> as a reviewer who
did not write it. Report, most serious first: behaviour that differs from the baseline and is not recorded as Decided;
settings, parameters, product ids or request ids that no longer bind or parse; any secret, token or CSR that could reach
a log or an exception message; tests removed without equivalent cover; code that repeats what the base class does; and
any rule in AGENTS.md that is broken. Change nothing. Give file and line for each finding.
```

## After that

- Run the migrated plugin against a sandbox or test account at the CA before release, and compare with the released
  version: enroll, read back, synchronize, renew, revoke.
- Have a person review the whole change. The checks cannot tell whether the baseline was right.
