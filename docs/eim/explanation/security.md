---
description: Who signs what in IoT Remote SIM Provisioning, why Ella eIM needs no GSMA certificate, and how it records audit logs.
---

# Security

!!! info
    To report a security vulnerability, please file a [Private Security Report](https://github.com/ellanetworks/esim/security/advisories/new).

## Who signs what

| Key | Holder | Signs |
| --- | ------ | ----- |
| eIM signing key, SK.EIM.ECDSA | Ella eIM | The eUICC Packages: profile operations and eIM changes. |
| eUICC key, SK.EUICC.ECDSA | The eUICC | The results of eUICC Packages, and the eUICC's side of a profile download. |
| SM-DP+ keys, SK.DPauth and SK.DPpb | The SM-DP+ | The SM-DP+'s side of a profile download, and the bound profile package. |

The eIM key and the SM-DP+ keys guard different things. Ella eIM can tell an eUICC to enable or delete a profile, but can't create or read one. The SM-DP+ can deliver a profile, but can't tell the eUICC to enable it.

## No GSMA certificate for the eIM

An eUICC trusts an SM-DP+ because its certificates chain to a certificate issuer (CI) the eUICC trusts, usually the GSMA CI. An SM-DP+ needs a GSMA audit to get one.

An eUICC trusts an eIM differently: it stores the eIM's public key in its eIM Configuration Data, loaded at manufacture or onboarding. See [Onboard a Device](../how_to/onboard_a_device.md). No CI is involved, so Ella eIM needs no GSMA certificate and no audit. The SM-DP+ that delivers the profiles still needs its own.

The flip side: whoever holds the eIM signing key controls the devices. Keep it on an [HSM](../how_to/use_an_hsm.md). Only an Admin can change the eIMs an eUICC trusts, because that hands the device to another eIM.

## eUICC certificates

Ella eIM checks that each result really comes from the eUICC: it verifies the signature with the eUICC certificate, and the certificate chain up to a CI in `trust.ci_certificates`. Production eUICCs chain to the GSMA CI.

When Ella eIM doesn't have the certificates yet, it keeps the result and verifies it once the IPA sends them.

### Revocation

A CI can revoke a certificate before it expires, for example when its key leaks. It publishes the revoked certificates in revocation lists (CRLs). Ella eIM checks eUICC and SM-DP+ certificates against them.

## ESipa TLS

Devices reach Ella eIM over TLS. The ESipa certificate can come from any CA, or be self-signed: the eIM Configuration Data can tell the IPA which certificate to trust. See [`eim config-data export`](../reference/cli.md#eim-config-data-export).

## Audit Logging

Ella eIM records who did what and when in its audit log. Admins and Auditors see it in the UI and the [Audit Logs API](../reference/api/audit_logs.md).

Each audit record contains:

| Field | Description |
|-------|-------------|
| **Timestamp** | RFC 3339 UTC timestamp. |
| **Actor** | Email of the user who performed the action, or `system` for Ella eIM. |
| **Action** | Machine-readable action identifier (e.g., `queue_psmos` or `auth_oidc_login`). |
| **IP** | Client IP address. |
| **Details** | Human-readable description. Actions with an API token name the token. |

### Retention

Audit logs are retained for **7 days** by default.
