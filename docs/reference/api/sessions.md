---
description: RESTful API reference for the session settings of Ella eSIM.
---

# Sessions

This section describes the RESTful API for the session settings.

## Get the Session Settings

This path returns the session settings.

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

This path updates the session settings.

| Method | Path                       |
| ------ | -------------------------- |
| PUT    | `/api/v1/session-settings` |

### Parameters

- `password_session_lifetime_seconds` (integer): The lifetime of a session started with a password.
- `idle_timeout_seconds` (integer): The time without activity after which a session ends.

### Sample Response

```json
{
    "result": {
        "password_session_lifetime_seconds": 28800,
        "idle_timeout_seconds": 900
    }
}
```
