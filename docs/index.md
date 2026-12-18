---
description: An SM-DP+ for remote eSIM provisioning - easy to operate, reliable, and secure.
---

# Ella eSIM

<p align="center">
  <img src="images/logo.svg" alt="Ella eSIM Logo" width="200" />
</p>

**Ella eSIM** provisions eSIM profiles onto devices over the air. It is an SM-DP+ for GSMA SGP.22 consumer Remote SIM Provisioning.

Ella eSIM has two apps: this SM-DP+, and an [eIM](eim/index.md) that manages the eSIM profiles of IoT devices.

## Key features

- **GSMA SGP.22 Compliant**: Ella eSIM implements the SM-DP+ of SGP.22 v2.5 and v2.7 consumer Remote SIM Provisioning.
- **Private or GSMA-Certified**: Deliver profiles to eUICCs that trust your own certificate issuer, or to any eUICC with certificates issued under the GSMA CI.
- **HSM-Backed Profile Binding**: The key that binds profiles to eUICCs stays on an HSM, such as a Thales Luna.
- **Encrypted Secrets**: Profile secrets and other secrets are encrypted at rest, in the database and in backups, with the key in a file or on an HSM.
- **Lightweight**: A single binary with an embedded UI, API and database. Install with snap, a binary, Docker or Kubernetes.
- **Single Sign-On**: Users log in through an identity provider, such as Google, Microsoft or Okta, over OpenID Connect.
- **Easy to Operate**: Manage profiles through a web interface or a RESTful API with an OpenAPI specification. Monitor Ella eSIM with logs, metrics (Prometheus), traces (OTel) and profiles, keep track of who did what with audit logs, and back up and restore your data.

## In this documentation

<div class="grid cards" markdown>

-   [__Tutorials__](tutorials/index.md)

    ---

    **Start here**: a hands-on introduction to Ella eSIM.

-   [__How-to Guides__](how_to/index.md)

    ---

    **Step-by-step guides** covering key operations and common tasks.

-   [__Reference__](reference/index.md)

    ---

    **Technical information** - API, configuration, metrics, and more.

-   [__Explanation__](explanation/index.md)

    ---

    **Discussion and clarification** of key topics.

</div>
