## Configuration reference

| Setting | Type | Required | Default | Description |
|---|---|---|---|---|
| `LocationId` | String | No |  | The GCP location ID where the project containing the target GCP CAS CA is located. For example, 'us-central1'. |
| `ProjectId` | String | No |  | The GCP project ID where the target GCP CAS CA is located |
| `CAPool` | String | No |  | The CA Pool ID in GCP CAS to use for certificate operations. If the CA Pool has resource name `projects/my-project/locations/us-central1/caPools/my-pool`, this field should be set to `my-pool` |
| `CAId` | String | No |  | The CA ID of a CA in the same CA Pool as CAPool. For example, to issue certificates from a CA with resource name `projects/my-project/locations/us-central1/caPools/my-pool/certificateAuthorities/my-ca`, this field should be set to `my-ca`. |
| `Enabled` | Bool | No | true | Flag to Enable or Disable gateway functionality. Disabling is primarily used to allow creation of the CA prior to configuration information being available. |
| `ServiceAccountKey` | String | No | (secret) | Optional JSON service account key for GCP authentication. When provided, this is used instead of Application Default Credentials (ADC). This is recommended for containerized environments where mounting a credentials file is not practical. Leave empty to use ADC. Secret: accepts the value itself (least preferred). |
| `SubjectSkipPattern` | String | No | \\ | A .NET regular expression matched against each certificate subject before the certificate is given to the Gateway. A matching certificate is skipped in synchronization and refused on enrollment, and logged by id. Blank turns it off. The suggested value matches any backslash: Gateway releases before 26.4 cannot read such a subject back, and one such certificate stops every later synchronization. |

## Product (template) parameters

| Setting | Type | Required | Default | Description |
|---|---|---|---|---|
| `CertificateLifetimeDays` | Number | No | 365 | The desired lifetime, in days, of the issued certificate. Used by GCP to create the `not_before_time` and `not_after_time` fields in the signed X.509 certificate. If the lifetime extends past the life of any CA in the issuing chain, this value will be truncated. Additionally, if the lifetime extends past the CA Pool's Maximum Lifetime, this value will be truncated accordingly. The default value is 365 days. |
