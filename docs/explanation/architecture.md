---
description: How Ella eSIM fits in Remote SIM Provisioning, and how it is built.
---

# Architecture

## The SM-DP+ in Remote SIM Provisioning

In GSMA SGP.22 consumer Remote SIM Provisioning, the SM-DP+ (Subscription Manager Data Preparation+) prepares eSIM profiles, binds each to one eUICC, and delivers it over the internet. The device's Local Profile Assistant (LPA) downloads the profile and installs it on the eUICC.

The SM-DP+ has three interfaces:

| Interface | Peer | Role |
| --------- | ---- | ---- |
| ES2+      | The operator | The operator orders, confirms and releases profiles. |
| ES9+      | The LPA | The LPA authenticates with the SM-DP+ and downloads a profile. |
| ES8+      | The eUICC, through the LPA | The SM-DP+ sends the bound profile package, end to end to the eUICC. |

Ella eSIM does not implement these interfaces yet. It targets lab use first, with the GSMA SGP.26 test certificates and test eUICCs, and later ES2+, so that Ella Core can order profiles.

## A single binary

Ella eSIM is one binary. It embeds:

- its web UI, built with React and served from the binary;
- its database, SQLite, in the one file at `db.path`;
- its HTTP API, which the UI uses, described by an OpenAPI specification.

There is no other service to run, so an install is one package, and a backup is one file. Ella SMSC, Ella IMS and Ella MOCN are built the same way.
