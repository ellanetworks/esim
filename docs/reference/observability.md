---
description: Reference for observability features in Ella eSIM.
---

# Observability

Ella eSIM supports four observability pillars: Metrics, Logs, Traces, and Profiles.

## Metrics

Ella eSIM exposes Prometheus metrics at [`GET /api/v1/metrics`](api/metrics.md).

| Format | `Accept` | Exemplars |
| --- | --- | --- |
| Prometheus text | `text/plain`, or none | No |
| OpenMetrics | `application/openmetrics-text` | Yes |

| Metric | Type | Description |
| --- | --- | --- |
| `ellaesim_build_info` | Gauge | Always 1, by `version`, `revision`, `branch`, `goversion`, `goos`, `goarch` and `tags` of the running build. |
| `ellaesim_profiles` | Gauge | Profiles, by [state](api/profiles.md#profile-state). |
| `ellaesim_certificate_expiry_timestamp_seconds` | Gauge | Expiry time of the SM-DP+ certificates, in seconds since the epoch, by role (`dpauth`, `dppb`, `dptls`). With `es9plus` only. |
| `ellaesim_es9plus_requests_total` | Counter | ES9+ requests, by function (`initiateAuthentication`, `authenticateClient`, `getBoundProfilePackage`, `handleNotification`, `cancelSession`) and result: `success`, `error`, or the subject and reason codes of the failure, such as `8.2.6/3.8`. Function `unknown`: ASN.1 requests rejected before the function is known, with result `1.3.1/2.1` (unreadable or undecodable body, wrong `Content-Type`), `1.3.2/2.2` (no `X-Admin-Protocol`) or `1.3.2/3.1` (unsupported `X-Admin-Protocol`). Every known function and result starts at 0. |
| `ellaesim_es9plus_request_duration_seconds` | Histogram | Duration of ES9+ requests, by function, `unknown` included. Buckets from 0.001 s to 60 s. |
| `ellaesim_profile_installations_total` | Counter | Profile installation results reported by eUICCs, by result (`installed`, `failed`). |
| `ellaesim_api_request_duration_seconds` | Histogram | Duration of API requests, by method, route (`/api/v1/profiles/{iccid}`) and status code. Buckets from 0.001 s to 60 s. Requests to `/api/v1/pprof/` and to no route are left out. |
| `ellaesim_database_query_duration_seconds` | Histogram | Duration of database calls, the wait for the connection included, by connection pool. Exemplars: `trace_id`, `span_id` of the sampled span. |
| `ellaesim_database_query_errors_total` | Counter | Failed database calls, by connection pool. |
| `ellaesim_database_storage_bytes` | Gauge | Size of the database on disk, by file: `main`, `wal`. |
| `ellaesim_ready_check` | Gauge | 1 when the readiness check passes, 0 when it fails, by check (`database`). |
| `go_*` | Gauge, Counter, Summary | Go runtime: goroutines, heap, garbage-collection pauses. |
| `process_*` | Gauge, Counter | Process: memory, CPU, open file descriptors, start time. |

## Traces

Ella eSIM exports [OpenTelemetry](https://opentelemetry.io/) traces when `telemetry.enabled` is set in the [configuration file](config_file.md).

| Property | Value |
| --- | --- |
| Export | OTLP over gRPC, without TLS |
| Sampling | Parent-based, always on for a trace Ella eSIM starts |
| Propagation | W3C Trace Context |
| ES9+ spans | No ICCID, IMSI, EID, MatchingID, confirmation code, key, code or profile content |

### Spans

| Span | Kind | Description |
| --- | --- | --- |
| `{method} {route}` | Server | A request to the API, except `/api/v1/livez`, `/api/v1/readyz`, `/api/v1/metrics` and `/api/v1/pprof/`, or to ES9+. Links to the caller's `traceparent`. |
| `ES9+/{function}` | Internal | An ES9+ function. |
| `sign` | Internal | A signature with CERT.DPauth or CERT.DPpb. |
| `verify eUICC chain` | Internal | A verification of the eUICC and EUM certificates. |
| `bind BPP` | Internal | The binding of a profile package. |
| `{operation}` | Client | A database call. |

### Attributes

| Attribute | Span | Values |
| --- | --- | --- |
| `rpc.method` | `ES9+/{function}` | The ES9+ function. |
| `rpc.response.status_code` | `ES9+/{function}` | `success`, `error`, or the subject and reason codes of the failure. |
| `ella.esim.certificate.role` | `sign` | `dpauth`, `dppb` |

## Profiles

Ella eSIM exposes the [net/http/pprof](https://pkg.go.dev/net/http/pprof) API at [`/api/v1/pprof/`](api/pprof.md).

## Logs

Ella eSIM writes its logs to standard output, one JSON object per line, at the level of `logging.level` in the [configuration file](config_file.md).

| Field | Description |
| --- | --- |
| `ts` | Time of the event. |
| `level` | `debug`, `info`, `warn` or `error`. |
| `msg` | What happened. |
| `trace_id` | Trace ID of the span the event happened in, as 32 hex digits. Absent outside a span. |
| `span_id` | Span ID of the span the event happened in, as 16 hex digits. Absent outside a span. |
| `trace_flags` | W3C trace flags of that span, as 2 hex digits: `01` when sampled. Absent outside a span. |

Other fields depend on the event.

### Audit events

Audit events are logs at level `info` with `msg` set to `audit event`.

| Field | Description |
| --- | --- |
| `action` | What was done, below. |
| `actor` | Email of the user who did it, `eid:` and the EID of the eUICC, or `lpa`. Empty when unknown. |
| `ip` | Address the request came from. |
| `details` | What was done, in words. |

| Action | Event |
| --- | --- |
| `initialize` | The first user was created. |
| `auth_login` | A login, successful or failed. |
| `auth_logout` | A logout. |
| `user_authentication` | A request with an invalid access token or API token. |
| `create_user`, `update_user`, `delete_user` | A user was created, had its role changed, or was deleted. |
| `update_user_password`, `delete_user_password` | A user's password was set or removed. |
| `create_api_token`, `delete_api_token` | An API token was created or deleted. |
| `create_profile_type`, `update_profile_type`, `delete_profile_type` | A profile type was created, updated or deleted. |
| `create_profile`, `delete_profile` | A profile was created or deleted. |
| `read_profile_codes` | The codes of a profile were read. |
| `create_download_order`, `cancel_download_order` | A download order was created or cancelled. |
| `read_activation_code` | The activation code of a download order was read. |
| `initiate_authentication`, `authenticate_client`, `get_bound_profile_package`, `cancel_session`, `handle_notification` | An ES9+ function, successful, rejected or ignored. |
| `update_profile_state` | ES9+ changed the state of a profile. |
