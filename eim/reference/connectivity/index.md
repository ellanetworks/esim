# Connectivity

The ports Ella eIM listens on.

| Port | Protocol | Purpose | Configuration |
| --- | --- | --- | --- |
| `5050` | TCP | HTTP API and UI, over HTTP or HTTPS. | `api` in the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>). |
| `5051` | TCP | [ESipa](<https://docs.ellanetworks.com/esim/eim/reference/esipa/index.md>) interface to IPAs, over HTTPS. | `esipa` in the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>). |

## Outbound connections

The connections Ella eIM opens.

| Destination | Port | Purpose |
| --- | --- | --- |
| The SM-DP+ address of a download or of a notification | From the address, default `443` | ES9+ over HTTPS: indirect downloads and notification forwarding. |
| The CRL distribution points of each CI | From the URL | CRL downloads, without `trust.crl_files`. |
| The `issuer` of the [single sign-on](<https://docs.ellanetworks.com/esim/eim/reference/api/oidc/index.md>) identity provider | From the URL | OpenID Connect discovery, keys and tokens. |
| `telemetry.otlp_endpoint` | From the endpoint | Traces. |
