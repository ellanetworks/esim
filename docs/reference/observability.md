---
description: Reference for observability features in Ella eSIM.
---

# Observability

Ella eSIM supports four observability pillars: Metrics, Logs, Traces, and Profiles.

## 1. Metrics

Ella eSIM exposes [Prometheus](https://prometheus.io/) metrics. See the [metrics API](api/metrics.md).

### Default Go metrics

Go runtime and process metrics, with the `go_` and `process_` prefixes.

### Custom metrics

| Metric | Description | Type |
| --- | --- | --- |
| `ellaesim_build_info` | Version of the running build. | Gauge |
| `ellaesim_profiles` | Profiles, labeled by `state`. | Gauge |
| `ellaesim_certificate_expiry_timestamp_seconds` | Expiry time of the SM-DP+ certificates, labeled by `role`. | Gauge |
| `ellaesim_es9plus_requests_total` | ES9+ requests, labeled by `function` and `result`. | Counter |
| `ellaesim_es9plus_request_duration_seconds` | Duration of ES9+ requests, labeled by `function`. | Histogram |
| `ellaesim_profile_installations_total` | Profile installations reported by eUICCs, labeled by `result`. | Counter |
| `ellaesim_api_request_duration_seconds` | Duration of API requests, labeled by `method`, `route` and `code`. | Histogram |
| `ellaesim_database_query_duration_seconds` | Duration of database calls, labeled by `pool`. | Histogram |
| `ellaesim_database_query_errors_total` | Failed database calls, labeled by `pool`. | Counter |
| `ellaesim_database_storage_bytes` | Size of the database on disk, labeled by `file`. | Gauge |
| `ellaesim_ready_check` | 1 when a readiness check passes, labeled by `check`. | Gauge |
| `ellaesim_encryption_node_locked` | 1 when Ella eSIM is locked. | Gauge |
| `ellaesim_encryption_key_available` | 1 when the encryption key is available. | Gauge |
| `ellaesim_encryption_undecryptable_reads_total` | Secrets that could not be decrypted. | Counter |

## 2. Logs

Ella eSIM writes system logs and audit logs to standard output, in JSON. See the [configuration file](config_file.md).

## 3. Traces

Ella eSIM exports [OpenTelemetry](https://opentelemetry.io/) traces over [OTLP (gRPC)](https://opentelemetry.io/docs/specs/otlp/) for API requests, ES9+ functions and database queries. See the [configuration file](config_file.md).

## 4. Profiles

Ella eSIM exposes the [net/http/pprof](https://pkg.go.dev/net/http/pprof) API. See the [pprof API](api/pprof.md).
