---
description: Limits and session lifetimes of the ES9+ interface of Ella SM-DP+.
---

# ES9+

The limits and session lifetimes of the ES9+ interface, which LPAs use to download profiles.

## Limits

Ella SM-DP+ refuses ES9+ requests above these limits. A download order that reaches its download or confirmation code limit is terminated.

| Limit | Value | Response |
| ----- | ----- | -------- |
| Requests per [source](connectivity.md#load-balancers) | 10 per second, bursts of 50 | `429` |
| RSP sessions per source waiting for AuthenticateClient | 20 | `429` |
| Live RSP sessions | 10000 | `503` |
| Download attempts per download order | 5 | `8.8.5` `6.4` |
| Wrong confirmation codes per download order | 5 | `8.2.7` `6.4` |

## Session lifetimes

Ella SM-DP+ ends an RSP session when its lifetime passes.

| RSP session | Lifetime |
| ----------- | -------- |
| Before AuthenticateClient | 1 minute from InitiateAuthentication |
| After AuthenticateClient | 10 minutes from AuthenticateClient |
| After GetBoundProfilePackage | 1 minute from GetBoundProfilePackage, within the 10 minutes from AuthenticateClient |
