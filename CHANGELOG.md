- Unreleased
  - The plugin now runs on the AnyCA plugin toolkit (`Keyfactor.CAPlugin.Toolkit.*`). Requests sent to GCP CAS, setting names, product IDs, request IDs, status numbers and the certificate text handed to the Gateway (PEM with headers) are unchanged except as listed below.
  - Build and compatibility
    - The `net6.0` build is no longer produced. The plugin builds for `net8.0` and `net10.0`.
    - Built against `Keyfactor.AnyGateway.IAnyCAPlugin` 3.3.0, `Keyfactor.PKI` 8.3.1 and `Keyfactor.Logging` 1.3.0 (previously 3.0.0, 5.5.0 and 1.1.1).
    - `manifest.json`, the `about.carest` block of `integration-manifest.json` and `docsource/reference/configuration.md` are generated from the code. `compatibility.json` states the minimum Gateway version and the target frameworks.
  - CA connection settings
    - A CA record saved without `Enabled` is now enabled, as the setting's default has always said. Previously it was treated as disabled.
    - Setting names are matched without regard to case.
    - `Enabled` accepts `true`, `false`, `yes`, `no`, `on`, `off`, `1` and `0` as text, in any case. Any other word is refused and the message names `Enabled`.
    - A value that is only blanks counts as not supplied: `LocationId`, `ProjectId` and `CAPool` are then reported missing, and a blank `CAId` or `ServiceAccountKey` means "not set".
    - A number given for a text setting is used as its text instead of refusing the configuration.
    - A refused configuration lists every problem in one message.
    - Testing or saving the CA connection no longer replaces the running configuration or client. New settings take effect when the Gateway initializes the plugin.
  - Enrollment
    - Fixed: a `CertificateLifetimeDays` that is not a whole number (including an empty value) no longer requests a 0-day certificate. The 365-day default is kept and the result message says the value was ignored.
    - A product ID that is not in the plugin's product list is refused before GCP is called, with `Unknown product '<id>'. Available products: ...`. The comparison ignores case. If the template list cannot be read the check is skipped with a warning.
    - A request that cannot be read as a certificate request, or whose signature does not verify, is refused before GCP is called.
    - On a disabled CA, enrollment returns a failed result with `The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.` instead of an unhandled error.
  - Products
    - The product (template) list is cached for five minutes. A template created in GCP can take that long to appear in the Gateway's list; enrolling with it works at once.
    - Product validation refuses an unknown or empty product ID.
    - A disabled CA offers an empty product list instead of raising an error.
  - Record lookup, revocation and synchronization
    - Operations on a disabled CA, or before the plugin is configured, fail with a clear message (`The CA plugin is disabled ...`, `The plugin has not been configured.`) instead of an unhandled error. Synchronization of a disabled CA completes with no records.
    - Revocation reasons above 8 are refused before GCP is called, and the message lists the accepted reasons. Reasons 0 to 8 are sent as before.
    - Every revocation writes audit log lines: `AUDIT revoke target=<id> outcome=Attempted ...`, then `Succeeded`, `Refused` or `Failed`.
    - Synchronization reads ahead at most 256 records, so a slow Gateway slows the listing down. A run stops if a quarter of at least 50 records cannot be handed to the Gateway.
    - A synchronization that is cancelled before it starts makes no call to GCP.
  - Logging
    - Each operation logs a start and end line at Information with its duration and a correlation id (for example `[enroll:<n>] begin`), its steps at Debug, and a failure at Error with the step that failed. The former Trace flow diagram, `Entered`/`Leaving` lines and several operation-specific messages are gone or reworded; log searches for the old wording need updating.
    - The configuration is logged in one line with `ServiceAccountKey` masked. The key is also masked in every later log line.
    - The CSR, subject, SAN values and extension values are no longer written by the request builder's Trace lines; a short fingerprint is written instead. The enrollment request and response Trace lines no longer carry the CSR.
    - A disabled CA is reported at Information instead of Warning.
- 1.3.4
  - Upgraded BouncyCastle.Cryptography from 2.0.0 to 2.6.2. The plugin now pins the same BouncyCastle build the AnyCA Gateway uses, so the sync subject guard parses subjects exactly as the gateway does and skips only certificates the gateway genuinely cannot parse (e.g. a CN ending in a dangling `\`, which GCP CAS will issue but RFC 4514 forbids). The 1.3.3 guard ran against the lenient 2.0.0 parser, which never threw on these shapes, so they were admitted and later aborted Command's Full Scan with "badly formatted directory string" (issue #30). Each skipped certificate is logged at error level (`[SYNC-SKIP]`) with its request ID, subject, and reason, and sync continues so a full sync can complete. The upgrade also clears the known BouncyCastle 2.0.0 security advisories.
- 1.3.3
  - Sync now skips bad/unparseable certificates returned from Google CAS instead of failing the sync.
- 1.3.2
  - Fixed Sans Being passed through Extensions Data, Google does not like this.
- 1.3.1
- 1.3.0
  - SaaS containerization changes with Google Credentials
- 1.2.2
  - Fixed Sync Issues at CA Level, was ignoring and always syncing at pool level
- 1.2.1
   - Doc Updates
- 1.2.0
    - Added Enable Flag
    - Dual Build Support
- 1.1.3
    - Fixed bug requiring FQDN to have "."
- 1.1.2
    - Fixed bug where CaId was required, now if not supplied with default to pool settings
- 1.1.1
    - Fixed bug with Enrollment and Auto Enrollment
    - Fixed issue where only DNS Sans are supported
    - Added additional Logging
- 1.1.0
    - Add support for external SANs/subject (not in CSR)
- 1.0.0
    - First production release of the GCP CAS AnyCA Gateway REST plugin that implements:
        * CA Sync:
            * Download all certificates issued by connected Enterprise tier CAs in GCP CAS (full sync).
            * Download all certificates issued by connected Enterprise tier CAs in GCP CAS issued after a specified time (incremental sync).
        * Certificate enrollment for all published GoDaddy Certificate SKUs:
            * Support certificate enrollment (new keys/certificate).
        * Certificate revocation:
            * Request revocation of a previously issued certificate.
