---
description: RESTful API reference for the session settings of Ella eSIM.
---

# Sessions

This section describes the RESTful API for the session settings. A session starts at login and is kept in the session cookie.

| Setting                             | Applies to                       | Default             | Allowed            |
| ----------------------------------- | -------------------------------- | ------------------- | ------------------ |
| `password_session_lifetime_seconds` | Sessions started with a password | `2592000` (30 days) | `300` to `2592000` |
| `idle_timeout_seconds`              | All sessions                     | `1800` (30 minutes) | `300` to `2592000` |

A session ends when its lifetime passes, or when no request is made with its access tokens for the idle timeout. API tokens have no idle timeout. Single sign-on sessions take their lifetime from [`session_lifetime_seconds`](oidc.md).

## Get the Session Settings

This path returns the session settings. It needs the Admin role.

| Method | Path                       |
| ------ | -------------------------- |
| GET    | `/api/v1/session-settings` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "password_session_lifetime_seconds": 2592000,
        "idle_timeout_seconds": 1800
    }
}
```

## Update the Session Settings

This path replaces the session settings. It needs the Admin role and a login, not an API token. A new password session lifetime applies to the sessions started afterwards. A new idle timeout applies to every session at once.

| Method | Path                       |
| ------ | -------------------------- |
| PUT    | `/api/v1/session-settings` |

### Parameters

- `password_session_lifetime_seconds` (integer): The lifetime of a session started with a password.
- `idle_timeout_seconds` (integer): The idle timeout of every session.

### Sample Response

```json
{
    "result": {
        "password_session_lifetime_seconds": 28800,
        "idle_timeout_seconds": 900
    }
}
```
