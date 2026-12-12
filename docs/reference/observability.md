---
description: Logs and metrics of Ella eSIM.
---

# Observability

## Logs

Ella eSIM writes JSON logs to standard output, one object per line.

| Field   | Description |
| ------- | ----------- |
| `ts`    | Time. |
| `level` | `debug`, `info`, `warn` or `error`. |
| `msg`   | Message. |

## Metrics

`GET /api/v1/metrics` returns the following metrics, along with the Go runtime and process metrics.

| Name | Type | Description |
| ---- | ---- | ----------- |
| `ellaesim_build_info` | Gauge | Version and revision of the build. |
| `ellaesim_api_request_duration_seconds` | Histogram | Duration of API requests. |
| `ellaesim_database_query_duration_seconds` | Histogram | Duration of database calls, by connection pool. |
| `ellaesim_database_query_errors_total` | Counter | Database calls that failed, by connection pool. |
| `ellaesim_database_storage_bytes` | Gauge | Size of the database on disk, by file. |
