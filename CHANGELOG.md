- 1.3.6
  - Fixed the subject guard wrongly skipping valid certificates. It parsed with BouncyCastle's default name table, which rejects the `S=` (state) and `G=` (given name) that .NET writes, logging `Unknown object id - S`. It now parses with the Gateway's own name table (Keyfactor.PKI `OIDLookup`), so those certificates sync normally.
  - Each sync now logs a `[SYNC-DIAG] Plugin build:` line with the loaded assembly's versions, file path and modified time, the active `SubjectSkipPattern`, and the BouncyCastle and Keyfactor.PKI builds the guard uses, so the gateway log shows which plugin build is actually running.
- 1.3.5
  - Added the optional `SubjectSkipPattern` CA Connection setting: a .NET regex matched against each certificate subject during sync. A match is skipped and logged as `[SYNC-SKIP]`, so the certificate never enters the AnyCA Gateway database. The default (`\\`) skips any subject containing a backslash, including validly escaped ones, because those have made the Gateway's certificate search return HTTP 500 for a whole page. Narrow it with a more specific pattern, or set it to an empty value to turn it off.
  - `GetSingleRecord` now applies the same subject guard as sync, so a certificate the Gateway cannot parse is refused instead of returned.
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
