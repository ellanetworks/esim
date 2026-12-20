# Observability

Ella SM-DP+ supports four observability pillars: Metrics, Logs, Traces, and Profiles.

## 1\. Metrics

Ella SM-DP+ exposes [Prometheus](<https://prometheus.io/>) metrics. See the [metrics API](<https://docs.ellanetworks.com/esim/reference/api/metrics/index.md>).

### Default Go metrics

Go runtime and process metrics, with the `go_` and `process_` prefixes.

### Custom metrics

Ella SM-DP+ metrics, with the `ellaesim_` prefix.

| Metric | Description | Type |
| --- | --- | --- |
| `ellaesim_build_info` | Version of the running build. | Gauge |
| `ellaesim_profiles` | Profiles, labeled by `state`. | Gauge |
| `ellaesim_certificate_expiry_timestamp_seconds` | Expiry time of the SM-DP+ certificates, labeled by `role`. | Gauge |
| `ellaesim_crl_next_update_timestamp_seconds` | Expiry time of the CRL held for each distribution point, labeled by `url`. `0` when no CRL is held. | Gauge |
| `ellaesim_es9plus_requests_total` | ES9+ requests, labeled by `function` and `result`. | Counter |
| `ellaesim_es9plus_request_duration_seconds` | Duration of ES9+ requests, labeled by `function`. | Histogram |
| `ellaesim_es2plus_requests_total` | ES2+ requests, labeled by `function` and `result`: `success`, `error`, or the subject and reason codes of the failure. | Counter |
| `ellaesim_es2plus_request_duration_seconds` | Duration of ES2+ requests, labeled by `function`. | Histogram |
| `ellaesim_es2plus_notifications_total` | ES2+ download progress notification attempts, labeled by `result`: `delivered`, `retried` or `failed`. | Counter |
| `ellaesim_smds_event_deletions_total` | SM-DS event deletion attempts, labeled by `result`: `deleted`, `retried` or `failed`. | Counter |
| `ellaesim_es2plus_backlog` | Pending items, labeled by `queue`: `notifications` or `smds_event_deletions`. | Gauge |
| `ellaesim_es12_requests_total` | ES12 requests to SM-DSs, labeled by `function` and `result`: `success`, `failure`, `unreachable` or `timeout`. | Counter |
| `ellaesim_es12_request_duration_seconds` | Duration of ES12 requests to SM-DSs, labeled by `function`. | Histogram |
| `ellaesim_profile_installations_total` | Profile installations reported by eUICCs, labeled by `result`. | Counter |
| `ellaesim_api_request_duration_seconds` | Duration of API requests, labeled by `method`, `route` and `code`. | Histogram |
| `ellaesim_oidc_logins_total` | Logins through the identity provider, labeled by `outcome`: `success`, `rate_limited`, `unavailable`, `failed`, `denied`, `not_set_up`, `email_not_verified`, `linked_elsewhere`, `link_required`, `no_group`, `groups_overage`, `too_many_users` or `error`. | Counter |
| `ellaesim_database_query_duration_seconds` | Duration of database calls, labeled by `pool`. | Histogram |
| `ellaesim_database_query_errors_total` | Failed database calls, labeled by `pool`. | Counter |
| `ellaesim_database_storage_bytes` | Size of the database on disk, labeled by `file`. | Gauge |
| `ellaesim_ready_check` | 1 when a readiness check passes, labeled by `check`. | Gauge |
| `ellaesim_encryption_node_locked` | 1 when Ella SM-DP+ is locked. | Gauge |
| `ellaesim_encryption_key_available` | 1 when the encryption key is available. | Gauge |
| `ellaesim_encryption_undecryptable_reads_total` | Secrets that could not be decrypted. | Counter |

## 2\. Logs

Ella SM-DP+ produces two types of logs:

- **System Logs**: General operational information about the system.
- **Audit Logs**: Logs of user and system actions for security and compliance. You can view audit logs and manage their retention via the [API](<https://docs.ellanetworks.com/esim/reference/api/audit_logs/index.md>) and the Web UI.

All logs are output to standard output in **JSON format**. See the [configuration file](<https://docs.ellanetworks.com/esim/reference/config_file/index.md>).

Each audit record is written to standard output as an `audit event` log line.

## 3\. Traces

Ella SM-DP+ exports [OpenTelemetry](<https://opentelemetry.io/>) traces over [OTLP (gRPC)](<https://opentelemetry.io/docs/specs/otlp/>) for API requests, ES9+, ES2+ and ES12 functions, ES2+ notifications and database queries. See the [configuration file](<https://docs.ellanetworks.com/esim/reference/config_file/index.md>).

## 4\. Profiles

Ella SM-DP+ exposes the [net/http/pprof](<https://pkg.go.dev/net/http/pprof>) API. See the [pprof API](<https://docs.ellanetworks.com/esim/reference/api/pprof/index.md>).
