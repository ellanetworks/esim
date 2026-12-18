---
description: Reference of the measured capacity and performance of Ella SM-DP+.
---

# Performance

Measured capacity of the host of the [system requirements](system_reqs.md).

## Provisioning

Profiles, then their download orders, created through the API with 16 concurrent requests, up to 1,250,000 profiles.

| Operation | Rate (/s) | Mean | p99 |
| --------- | --------- | ---- | --- |
| Profile creation | 1,536 | 10 ms | 31 ms |
| Download order creation | 1,258 | 13 ms | 57 ms |

## Downloads

Download time: from InitiateAuthentication to the response to HandleNotification with the installation result, measured at the LPA. Each download is from a different eUICC, with more than 1,000,000 profiles in the database.

| Rate (/s) | Downloads per hour | Success rate | Mean | p99 | CPU (cores) | Resident memory |
| --------- | ------------------ | ------------ | ---- | --- | ----------- | --------------- |
| 100 | 360,000 | 100% | 12 ms | 26 ms | 0.95 | 39 MiB |
| 200 | 720,000 | 100% | 49 ms | 236 ms | 1.67 | 42 MiB |
| 400 | 1,440,000 | 37.8% | 41.6 s | 59.8 s | 1.77 | 1.4 GiB |

## Resources

| Item | Value |
| ---- | ----- |
| Resident memory, idle | 22 to 72 MiB |
| Database size per profile, with its download order | 4.9 KB |
| Database growth per download | 5.2 KB |

## Limits

| Limit | Value |
| ----- | ----- |
| Download rate | 200/s |
| Live RSP sessions | 10,000. New downloads above it fail with `503`. |
| Profiles | 1,250,000 tested |

## Test Setup

| Item | Value |
| ---- | ----- |
| Version | Ella SM-DP+ built from source, after v0.0.1 |
| Configuration | Default limits, `info` logs, ES9+ on port 443 |
| Host | Google Cloud `n2-custom-2-4096`: 2 vCPU, 4 GB RAM, 30 GB `pd-balanced` disk |
| Operating system | Ubuntu 26.04.1, Linux 7.0 |
| Load generator | Google Cloud `n2-standard-8` in the same zone |
| eUICCs | Simulated, one per download, JSON binding |
