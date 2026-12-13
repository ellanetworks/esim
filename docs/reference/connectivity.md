---
description: Ports that Ella eSIM listens on, and how it sees client addresses.
---

# Connectivity

The ports Ella eSIM listens on.

| Port   | Protocol | Purpose | Configuration |
| ------ | -------- | ------- | ------------- |
| `5040` | TCP      | HTTP API and UI, over HTTP or HTTPS. | `api` in the [configuration file](config_file.md). |
| `443`  | TCP      | ES9+ interface to LPAs, over HTTPS. | `es9plus` in the [configuration file](config_file.md). |

## Load balancers

Ella eSIM applies its [ES9+ limits](es9plus.md) per source. A source is the TCP peer address: an IPv4 address, or an IPv6 /64 prefix.

Behind a load balancer that replaces the client address, all LPAs share one source. A Kubernetes Service of type `LoadBalancer` or `NodePort` with `externalTrafficPolicy: Local` keeps the client address. `Cluster` replaces it with a node address.
