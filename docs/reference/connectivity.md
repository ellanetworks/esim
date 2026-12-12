---
description: Ports that Ella eSIM listens on, and the HTTP status codes of ES9+.
---

# Connectivity

| Port   | Protocol | Purpose | Configuration |
| ------ | -------- | ------- | ------------- |
| `5040` | TCP      | HTTP API and UI, over HTTP or HTTPS. | `api` in the [configuration file](config_file.md). |
| `443`  | TCP      | ES9+ interface to LPAs, over HTTPS. | `es9plus` in the [configuration file](config_file.md). |
