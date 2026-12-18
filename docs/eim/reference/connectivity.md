---
description: Ports that Ella eIM listens on and connections it opens.
---

# Connectivity

The ports Ella eIM listens on.

| Port   | Protocol | Purpose | Configuration |
| ------ | -------- | ------- | ------------- |
| `5050` | TCP      | HTTP API and UI, over HTTP or HTTPS. | `api` in the [configuration file](config_file.md). |
| `5051` | TCP      | [ESipa](esipa.md) interface to IPAs, over HTTPS. | `esipa` in the [configuration file](config_file.md). |

## Outbound connections

The connections Ella eIM opens.

| Destination | Port | Purpose |
| ----------- | ---- | ------- |
| The SM-DP+ address of a download or of a notification | From the address, default `443` | ES9+ over HTTPS: indirect downloads and notification forwarding. |
| The CRL distribution points of each CI | From the URL | CRL downloads, without `trust.crl_files`. |
| The `issuer` of the [single sign-on](api/oidc.md) identity provider | From the URL | OpenID Connect discovery, keys and tokens. |
| `telemetry.otlp_endpoint` | From the endpoint | Traces. |
