# Observability

Ella eIM supports four observability pillars: Metrics, Logs, Traces, and Profiles.

## 1\. Metrics

Ella eIM exposes [Prometheus](<https://prometheus.io/>) metrics. See the [metrics API](<https://docs.ellanetworks.com/esim/eim/reference/api/metrics/index.md>).

### Default Go metrics

Go runtime and process metrics, with the `go_` and `process_` prefixes.

### Custom metrics

Ella eIM metrics, with the `ellaeim_` prefix, and the metrics it shares with the SM-DP+, with the `ellaesim_` prefix.

| Metric | Description | Type |
| --- | --- | --- |
| `ellaeim_esipa_requests_total` | ESipa requests, labeled by `binding` (`asn1`, `json`), `function` and `result`. | Counter |
| `ellaesim_build_info` | Version of the running build. | Gauge |
| `ellaesim_crl_next_update_timestamp_seconds` | Expiry time of the CRL held for each distribution point, labeled by `url`. `0` when no CRL is held. | Gauge |
| `ellaesim_api_request_duration_seconds` | Duration of API requests, labeled by `method`, `route` and `code`. | Histogram |
| `ellaesim_oidc_logins_total` | Logins through the identity provider, labeled by `outcome`: `success`, `rate_limited`, `unavailable`, `failed`, `denied`, `not_set_up`, `email_not_verified`, `linked_elsewhere`, `link_required`, `no_group`, `groups_overage`, `too_many_users` or `error`. | Counter |
| `ellaesim_database_query_duration_seconds` | Duration of database calls, labeled by `pool`. | Histogram |
| `ellaesim_database_query_errors_total` | Failed database calls, labeled by `pool`. | Counter |
| `ellaesim_database_storage_bytes` | Size of the database on disk, labeled by `file`. | Gauge |
| `ellaesim_ready_check` | 1 when a readiness check passes, labeled by `check`. | Gauge |
| `ellaesim_encryption_node_locked` | 1 when Ella eIM is locked. | Gauge |
| `ellaesim_encryption_key_available` | 1 when the encryption key is available. | Gauge |
| `ellaesim_encryption_undecryptable_reads_total` | Secrets that could not be decrypted. | Counter |

#### ESipa results

The `result` label of `ellaeim_esipa_requests_total`.

| Result | Description |
| --- | --- |
| `euicc_package`, `ipa_euicc_data`, `profile_download_trigger` | GetEimPackage returned this kind of package. |
| `no_package` | GetEimPackage returned `noEimPackageAvailable`. |
| `ok` | The function succeeded. |
| `error` | The function returned an error to the IPA. |
| `malformed` | The request could not be decoded. |
| `unsupported_protocol` | The `X-Admin-Protocol` header is not supported. |
| `unsupported_content_type` | The content type is not supported. |
| `unreadable` | The body is over 1 MiB or could not be read. |
| `not_found` | The JSON function does not exist. |
| `not_supported` | The function is not supported. |
| `internal_error` | Ella eIM failed. |

## 2\. Logs

Ella eIM produces two types of logs:

- **System Logs**: General operational information about the system.
- **Audit Logs**: Logs of user and system actions for security and compliance. You can view audit logs and manage their retention via the [API](<https://docs.ellanetworks.com/esim/eim/reference/api/audit_logs/index.md>) and the Web UI.

All logs are output to standard output in **JSON format**. See the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>).

Each audit record is written to standard output as an `audit event` log line.

## 3\. Traces

Ella eIM exports [OpenTelemetry](<https://opentelemetry.io/>) traces over [OTLP (gRPC)](<https://opentelemetry.io/docs/specs/otlp/>) for API requests and database queries. See the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>).

## 4\. Profiles

Ella eIM exposes the [net/http/pprof](<https://pkg.go.dev/net/http/pprof>) API. See the [pprof API](<https://docs.ellanetworks.com/esim/eim/reference/api/pprof/index.md>).
