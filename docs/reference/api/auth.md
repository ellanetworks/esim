---
description: RESTful API reference for logging in to Ella SM-DP+.
---

# Authentication

Authentication is how a user gets an access token for the API.

## Log In

This path logs a user in, returns an access token and sets the session cookie.

| Method | Path                 |
| ------ | -------------------- |
| POST   | `/api/v1/auth/login` |

### Request Body

| Field      | Type   | Required | Description |
| ---------- | ------ | -------- | ----------- |
| `email`    | string | Yes      | Email address. |
| `password` | string | Yes      | Password. |

### Response Fields

| Field     | Type   | Description |
| --------- | ------ | ----------- |
| `message` | string | `Login successful`. |
| `token`   | string | Access token, valid for 15 minutes. |

### Sample Response

```json
{
    "result": {
        "message": "Login successful",
        "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    }
}
```

## Refresh the Access Token

This path returns a new access token for the session of the cookie.

| Method | Path                   |
| ------ | ---------------------- |
| POST   | `/api/v1/auth/refresh` |

### Response Fields

| Field   | Type   | Description |
| ------- | ------ | ----------- |
| `token` | string | Access token, valid for 15 minutes. |

## Log Out

This path ends the session of the cookie.

| Method | Path                  |
| ------ | --------------------- |
| POST   | `/api/v1/auth/logout` |

### Response Fields

| Field          | Type   | Description |
| -------------- | ------ | ----------- |
| `redirect_url` | string | Logout URL of the identity provider. |

### Sample Response

```json
{
    "result": {
        "redirect_url": "https://idp.example.com/realms/esim/protocol/openid-connect/logout?client_id=esim&post_logout_redirect_uri=https%3A%2F%2Fesim.example.com%2Flogin"
    }
}
```

## Get the Single Sign-On Option

This path returns whether single sign-on is enabled.

| Method | Path                |
| ------ | ------------------- |
| GET    | `/api/v1/auth/oidc` |

### Response Fields

| Field          | Type    | Description |
| -------------- | ------- | ----------- |
| `enabled`      | boolean | Single sign-on is enabled. |
| `display_name` | string  | Name on the login button. |

### Sample Response

```json
{
    "result": {
        "enabled": true,
        "display_name": "Keycloak"
    }
}
```

## Log In Through the Identity Provider

This path redirects the browser to the identity provider.

| Method | Path                      |
| ------ | ------------------------- |
| GET    | `/api/v1/auth/oidc/login` |

### Query Parameters

| Name   | In    | Type   | Description |
| ------ | ----- | ------ | ----------- |
| `link` | query | string | `1` links the identity provider account to the user of the session cookie. |

## Return From the Identity Provider

This path is the redirect URL of the identity provider.

| Method | Path                         |
| ------ | ---------------------------- |
| GET    | `/api/v1/auth/oidc/callback` |

## Session Cookie

The session cookie holds the session that refreshes the access token.

| Name                    | When |
| ----------------------- | ---- |
| `esim_session`          | Over HTTP. |
| `__Host-esim_session`   | Over HTTPS. |
