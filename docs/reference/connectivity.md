---
description: Ports that Ella SM-DP+ listens on, connections it opens, and how it sees client addresses.
---

# Connectivity

The ports Ella SM-DP+ listens on.

| Port   | Protocol | Purpose | Configuration |
| ------ | -------- | ------- | ------------- |
| `5040` | TCP      | HTTP API and UI, over HTTP or HTTPS. | `api` in the [configuration file](config_file.md). |
| `443`  | TCP      | ES9+ interface to LPAs, over HTTPS. | `es9plus` in the [configuration file](config_file.md). |
| `5041` | TCP      | ES2+ interface to operators, over HTTPS with client certificates. | `es2plus` in the [configuration file](config_file.md). |

## Outbound connections

The connections Ella SM-DP+ opens.

| Destination | Port | Purpose |
| ----------- | ---- | ------- |
| The `notification_url` of an [ES2+ client](api/es2plus_clients.md) | From the URL | ES2+ download progress notifications. |
| The `smdsAddress` of an ES2+ ConfirmOrder | `443` | ES12 event registration and deletion. |
| The CRL distribution points of each CI | From the URL | CRL downloads, without `smdp.crl_files`. |
| The `issuer` of the [single sign-on](api/oidc.md) identity provider | From the URL | OpenID Connect discovery, keys and tokens. |
| `telemetry.otlp_endpoint` | From the endpoint | Traces. |

## Load balancers

Ella SM-DP+ applies its [ES9+ limits](es9plus.md) per source. A source is the TCP peer address: an IPv4 address, or an IPv6 /64 prefix.

Behind a load balancer that replaces the client address, all LPAs share one source. A Kubernetes Service of type `LoadBalancer` or `NodePort` with `externalTrafficPolicy: Local` keeps the client address. `Cluster` replaces it with a node address.
