---
description: RESTful API reference for configuring single sign-on through OpenID Connect in Ella SM-DP+.
---

# Single Sign-On

The OIDC settings configure single sign-on through an OpenID Connect identity provider.

## Get the OIDC Settings

This path returns the OIDC settings.

| Method | Path           |
| ------ | -------------- |
| GET    | `/api/v1/oidc` |

### Response Fields

| Field                      | Type    | Description |
| -------------------------- | ------- | ----------- |
| `enabled`                  | boolean | Single sign-on is enabled. |
| `external_url`             | string  | URL of Ella SM-DP+. |
| `redirect_url`             | string  | Redirect URL to register at the identity provider. |
| `post_logout_redirect_url` | string  | Post-logout redirect URL to register at the identity provider. |
| `issuer`                   | string  | Issuer URL. |
| `client_id`                | string  | Client ID. |
| `client_secret_set`        | boolean | A client secret is stored. |
| `display_name`             | string  | Name on the login button. |
| `scopes`                   | array   | Scopes. |
| `session_lifetime_seconds` | int     | Session lifetime. |
| `trust_unverified_email`   | boolean | Accept emails without `email_verified`. |
| `ca_certificate`           | string  | PEM CA certificates of the identity provider. |
| `ca_certificates`          | array   | `subject` and `not_after` (RFC 3339) of each certificate in `ca_certificate`. |
| `groups_claim`             | string  | Claim holding the user's groups. |
| `group_roles`              | array   | `group` to `role_id` mappings. |

### Sample Response

```json
{
    "result": {
        "enabled": true,
        "external_url": "https://esim.example.com",
        "redirect_url": "https://esim.example.com/api/v1/auth/oidc/callback",
        "post_logout_redirect_url": "https://esim.example.com/login",
        "issuer": "https://idp.example.com/realms/esim",
        "client_id": "esim",
        "client_secret_set": true,
        "display_name": "Keycloak",
        "scopes": ["openid", "email", "profile"],
        "session_lifetime_seconds": 86400,
        "trust_unverified_email": false,
        "ca_certificate": "",
        "ca_certificates": [],
        "groups_claim": "groups",
        "group_roles": [
            {"group": "esim-admins", "role_id": 1},
            {"group": "noc", "role_id": 3}
        ]
    }
}
```

## Update the OIDC Settings

This path replaces the OIDC settings.

| Method | Path           |
| ------ | -------------- |
| PUT    | `/api/v1/oidc` |

### Request Body

| Field                      | Type    | Required           | Description |
| -------------------------- | ------- | ------------------ | ----------- |
| `enabled`                  | boolean | Yes                | Single sign-on is enabled. |
| `external_url`             | string  | When enabled       | URL of Ella SM-DP+. |
| `issuer`                   | string  | When enabled       | Issuer URL. |
| `client_id`                | string  | When enabled       | Client ID. |
| `client_secret`            | string  | When enabled       | Client secret. |
| `display_name`             | string  | When enabled       | Name on the login button. |
| `scopes`                   | array   | Yes                | Scopes. |
| `session_lifetime_seconds` | int     | Yes                | Session lifetime. |
| `trust_unverified_email`   | boolean | No                 | Accept emails without `email_verified`. Default `false`. |
| `ca_certificate`           | string  | No                 | PEM CA certificates of the identity provider. |
| `groups_claim`             | string  | With `group_roles` | Claim holding the user's groups. |
| `group_roles`              | array   | No                 | `{group, role_id}` mappings. |
