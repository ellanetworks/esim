# Ella eIM

[![Ella eSIM Logo](<https://docs.ellanetworks.com/esim/images/logo.svg>)](<https://docs.ellanetworks.com/esim/images/logo.svg>)

**Ella eIM** manages the eSIM profiles of IoT devices over the air. It is an eIM for GSMA SGP.32 IoT Remote SIM Provisioning.

The eIM works with any SM-DP+: [Ella SM-DP+](<https://docs.ellanetworks.com/esim/index.md>) or a third-party one. Use it with the Ella SM-DP+ to run both ends of IoT provisioning yourself, or on its own to manage devices whose profiles come from an operator's SM-DP+.

## Key features

- **GSMA SGP.32 Compliant**: Ella eIM implements the eIM of SGP.32 v1.3 IoT Remote SIM Provisioning.
- **Profile Downloads**: Trigger profile downloads with an activation code, directly from the device or relayed through the eIM.
- **Profile State Management**: Enable, disable, delete and list profiles, with rollback, fallback and default SM-DP+ settings.
- **No GSMA Certificate Needed**: Devices trust the eIM through its key, loaded on the eUICC at manufacture or onboarding.
- **HSM-Backed Signing**: The key that signs eUICC Packages stays on an HSM.
- **Encrypted Secrets**: Secrets are encrypted at rest, in the database and in backups, with the key in a file or on an HSM.
- **Lightweight**: A single binary with an embedded UI, API and database.
- **Single Sign-On**: Users log in through an identity provider, such as Google, Microsoft or Okta, over OpenID Connect.
- **Easy to Operate**: Manage devices through a web interface or a RESTful API with an OpenAPI specification. Monitor Ella eIM with logs, metrics (Prometheus), traces (OTel) and profiles, keep track of who did what with audit logs, and back up and restore your data.

## In this documentation

- [**Tutorials**](<https://docs.ellanetworks.com/esim/eim/tutorials/index.md>)

  ---

  **Start here**: a hands-on introduction to Ella eIM.
- [**How-to Guides**](<https://docs.ellanetworks.com/esim/eim/how_to/index.md>)

  ---

  **Step-by-step guides** covering key operations and common tasks.
- [**Reference**](<https://docs.ellanetworks.com/esim/eim/reference/index.md>)

  ---

  **Technical information** - API, configuration, metrics, and more.
- [**Explanation**](<https://docs.ellanetworks.com/esim/eim/explanation/index.md>)

  ---

  **Discussion and clarification** of key topics.
