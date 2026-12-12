---
description: RESTful API reference for the Prometheus metrics of Ella eSIM.
---

# Metrics

This path returns the metrics of Ella eSIM in the [Prometheus exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/#text-format-details), or in OpenMetrics, negotiated from the request's `Accept` header. See [Observability](../observability.md).

| Method | Path              |
| ------ | ----------------- |
| GET    | `/api/v1/metrics` |
