---
description: How Ella eSIM fits in Remote SIM Provisioning, and how it is built.
---

# Architecture

## Remote SIM Provisioning

Ella eSIM is an SM-DP+, the server that prepares eSIM profiles, binds each to one eUICC, and delivers it over the internet. The device's Local Profile Assistant (LPA) downloads the profile and installs it on the eUICC.

The SM-DP+ has three interfaces:

| Interface | Peer | Role |
| --------- | ---- | ---- |
| ES2+      | The operator | The operator orders, confirms and releases profiles. |
| ES9+      | The LPA | The LPA authenticates with the SM-DP+ and downloads a profile. |
| ES8+      | The eUICC, through the LPA | The SM-DP+ sends the bound profile package, end to end to the eUICC. |

Ella eSIM implements ES9+, and ES8+ through it. Profiles are ordered through its API.

## eSIM in private networks

Private network operators need to configure their subscribers with specific PLMNs, IMSIs and other parameters.

However, a phone's eSIM chip only accepts profiles from servers that the GSMA has approved. This is set at the factory and can't be changed. This forces a choice on the private network operator:

- **Physical SIM cards** instead of eSIM. This requires purchasing and distributing physical SIM cards.
- **A GSMA-approved SM-DP+** that delivers the profiles.
- **A private SM-DP+** that delivers the profiles. This requires eUICCs that trust the private SM-DP+'s certificate issuer, such as test eUICCs or eUICCs built for the operator.

Ella eSIM can serve as either: a private SM-DP+, or a GSMA-approved one once the GSMA has audited the operator that runs it and issued its certificates.

## A single binary

Ella eSIM is one binary that embeds its web UI, its HTTP API and its SQLite database.
