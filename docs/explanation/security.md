---
description: Which certificates Ella eSIM trusts, which eUICCs it supports, and how it records audit logs.
---

# Security

!!! info
    To report a security vulnerability, please file a [Private Security Report](https://github.com/ellanetworks/esim/security/advisories/new).

## Certificates

### Issuers

An eUICC only accepts an SM-DP+ whose certificates come from a certificate issuer (CI) it trusts. Production eUICCs trust the GSMA CI. Test eUICCs trust test CIs, such as the SGP.26 test CI.

[Lab certificates](../how_to/mint_lab_certificates.md) work with test eUICCs only. A production SM-DP+ needs certificates issued under the GSMA CI.

### Supported eUICCs

Ella eSIM works with eUICCs that support NIST P-256 certificates, as defined in SGP.22 v2.5 (variant O). eUICCs that only support Brainpool curves or v3 certificate chains cannot download.

### Revocation

A CI can revoke a certificate before it expires, for example when its key leaks. Each CI publishes revocation lists (CRLs) of its revoked CI, EUM and SM-DP+ certificates. Revoking an EUM certificate revokes the eUICCs it issued.

Without a current CRL, Ella eSIM refuses downloads rather than risk serving a revoked eUICC. It also stops serving downloads when its own certificate is revoked or expires, until it is replaced.

## Audit Logging

Ella eSIM records security-relevant events as audit records in its database. The UI and the [Audit Logs API](../reference/api/audit_logs.md) show them to Admins and Auditors. These records show who did what and when.

Each audit record contains:

| Field | Description |
|-------|-------------|
| **Timestamp** | RFC 3339 UTC timestamp. |
| **Actor** | Email of the user who performed the action, `system` for Ella eSIM, or the eUICC for ES9+ events. |
| **Action** | Machine-readable action identifier (e.g., `auth_login` or `auth_oidc_login`). |
| **IP** | Client IP address. |
| **Details** | Human-readable description. Actions with an API token name the token. |

### Retention

Audit logs are retained for **7 days** by default. The retention period is configurable through the [Audit Logs API](../reference/api/audit_logs.md).

## Post-Quantum

Ella eSIM supports post-quantum key exchanges:

- **API and UI**: TLS 1.3 uses the hybrid X25519MLKEM768 key exchange when the client supports it.
- **ES9+**: TLS uses the classical P-256 key exchange.
- **Profile binding**: the profile is encrypted with keys agreed over P-256 with the eUICC. SGP.22 has no post-quantum alternative.
