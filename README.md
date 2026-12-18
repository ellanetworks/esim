# Ella eSIM (alpha)

<p align="center">
  <img src="docs/images/logo.svg" alt="Ella eSIM" width="120"/>
</p>

**Ella eSIM** provisions eSIM profiles onto devices over the air. It has two apps: Ella SM-DP+, for GSMA SGP.22 consumer Remote SIM Provisioning, and Ella eIM, which manages the eSIM profiles of IoT devices with GSMA SGP.32.

## Key Features

- **GSMA SGP.22 Compliant**: Ella SM-DP+ implements SGP.22 v2.5 and v2.7 consumer Remote SIM Provisioning.
- **GSMA SGP.32 Compliant**: Ella eIM implements the eIM of SGP.32 v1.3 IoT Remote SIM Provisioning: it downloads, enables, disables and deletes the profiles of IoT devices.
- **Private or GSMA-Certified**: Deliver profiles to eUICCs that trust your own certificate issuer, or to any eUICC with certificates issued under the GSMA CI.
- **HSM-Backed Profile Binding**: The key that binds profiles to eUICCs stays on an HSM, such as a Thales Luna.
- **Encrypted Secrets**: Profile secrets and other secrets are encrypted at rest, in the database and in backups, with the key in a file or on an HSM.
- **Lightweight**: Each app is a single binary with an embedded UI, API and database. Install with snap, a binary, Docker or Kubernetes.
- **Single Sign-On**: Users log in through an identity provider, such as Google, Microsoft or Okta, over OpenID Connect.
- **Easy to Operate**: Manage profiles and devices through a web interface or a RESTful API with an OpenAPI specification. Monitor both apps with logs, metrics (Prometheus), traces (OTel) and profiles, keep track of who did what with audit logs, and back up and restore your data.

## Quick Links

- [Website](https://ellanetworks.com/)
- [Documentation](https://docs.ellanetworks.com/esim/)
- [Ella Core](https://github.com/ellanetworks/core)
- [Contributing](CONTRIBUTING.md)

## License

Ella eSIM is licensed under Business Source (BUSL-1.1).

You need a [Production License](https://ellanetworks.com/pricing) to run Ella eSIM in production. For more information, view our [License FAQ](https://ellanetworks.com/license-faq).
