---
description: RESTful API reference for logging in to Ella eSIM.
---

# Authentication

This section describes the RESTful API for user authentication.

## Log In

This path logs a user in, returns an access token and sets the session cookie.

| Method | Path                 |
| ------ | -------------------- |
| POST   | `/api/v1/auth/login` |

### Request Body

| Field      | Type   | Required | Description |
| ---------- | ------ | -------- | ----------- |
| `email`    | string | Yes      | Email address, in any case. |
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

This path ends the session of the cookie, clears the cookie, and answers `204 No Content`.

| Method | Path                  |
| ------ | --------------------- |
| POST   | `/api/v1/auth/logout` |

## Session Cookie

The session cookie holds the session that refreshes the access token.

| Name                    | When |
| ----------------------- | ---- |
| `esim_session`          | Over HTTP. |
| `__Host-esim_session`   | Over HTTPS. |
