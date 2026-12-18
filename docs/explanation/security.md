---
description: Which certificates Ella SM-DP+ trusts, which eUICCs it supports, and how it records audit logs.
---

# Security

!!! info
    To report a security vulnerability, please file a [Private Security Report](https://github.com/ellanetworks/esim/security/advisories/new).

## Certificates

### Issuers

An eUICC only accepts an SM-DP+ whose certificates come from a certificate issuer (CI) it trusts. Production eUICCs trust the GSMA CI. Test eUICCs trust test CIs, such as the SGP.26 test CI.

[Lab certificates](../how_to/mint_lab_certificates.md) work with test eUICCs only. A production SM-DP+ needs certificates issued under the GSMA CI.

### Supported eUICCs

Ella SM-DP+ works with eUICCs that support NIST P-256 certificates.

### Revocation

A CI can revoke a certificate before it expires, for example when its key leaks. It publishes the revoked certificates in revocation lists (CRLs).

Ella SM-DP+ refuses downloads to revoked eUICCs. Without a current CRL, it refuses all downloads.

## Audit Logging

Ella SM-DP+ records who did what and when in its audit log. Admins and Auditors see it in the UI and the [Audit Logs API](../reference/api/audit_logs.md).

Each audit record contains:

| Field | Description |
|-------|-------------|
| **Timestamp** | RFC 3339 UTC timestamp. |
| **Actor** | Email of the user who performed the action, `system` for Ella SM-DP+, or the eUICC for ES9+ events. |
| **Action** | Machine-readable action identifier (e.g., `auth_login` or `auth_oidc_login`). |
| **IP** | Client IP address. |
| **Details** | Human-readable description. Actions with an API token name the token. |

### Retention

Audit logs are retained for **7 days** by default.

## Post-Quantum

Ella SM-DP+ supports post-quantum key exchanges:

- **API and UI**: TLS 1.3 uses the hybrid X25519MLKEM768 key exchange when the client supports it.
- **ES9+**: TLS uses the classical P-256 key exchange.
- **Profile binding**: keys are agreed over P-256. SGP.22 has no post-quantum alternative.
