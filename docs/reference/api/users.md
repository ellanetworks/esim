---
description: RESTful API reference for managing users and API tokens.
---

# Users

A user is a person who logs in to Ella eSIM, with a [role](index.md#roles). An API token is a long-lived token of a user, for scripts and tools.

## Get My User

This path returns the calling user.

| Method | Path               |
| ------ | ------------------ |
| GET    | `/api/v1/users/me` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "email": "admin@ellanetworks.com",
        "role_id": 1,
        "password_set": true,
        "oidc_linked": false
    }
}
```

## Change My Password

This path changes the password of the calling user.

| Method | Path                        |
| ------ | --------------------------- |
| PUT    | `/api/v1/users/me/password` |

### Parameters

- `current_password` (string): The current password.
- `password` (string): The new password, 12 to 72 bytes.

### Sample Response

```json
{
    "result": {
        "message": "Password updated successfully"
    }
}
```

## List My API Tokens

This path returns the API tokens of the calling user.

| Method | Path                          |
| ------ | ----------------------------- |
| GET    | `/api/v1/users/me/api-tokens` |

### Query Parameters

| Name       | In    | Type | Default | Allowed | Description               |
| ---------- | ----- | ---- | ------- | ------- | ------------------------- |
| `page`     | query | int  | `1`     | `>= 1`  | 1-based page index.       |
| `per_page` | query | int  | `25`    | `1…100` | Number of items per page. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "id": "a1b2c3d4e5f6",
                "name": "monitoring",
                "created_at": "2026-12-12T15:53:00.192Z",
                "expires_at": "2027-12-12T00:00:00Z",
                "last_used_at": "2026-12-12T16:00:00Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create an API Token

This path creates an API token for the calling user. The token is returned once.

| Method | Path                          |
| ------ | ----------------------------- |
| POST   | `/api/v1/users/me/api-tokens` |

### Parameters

- `name` (string): The name of the API token.
- `expires_at` (string, optional): The expiry time, in RFC 3339. The token does not expire when absent.

### Sample Response

```json
{
    "result": {
        "token": "ellaesim_a1b2c3d4e5f6_s3cr3t"
    }
}
```

## Delete an API Token

This path deletes an API token of the calling user.

| Method | Path                               |
| ------ | ---------------------------------- |
| DELETE | `/api/v1/users/me/api-tokens/{id}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "API token deleted successfully"
    }
}
```

## List Users

This path returns the list of users.

| Method | Path            |
| ------ | --------------- |
| GET    | `/api/v1/users` |

### Query Parameters

| Name       | In    | Type | Default | Allowed | Description               |
| ---------- | ----- | ---- | ------- | ------- | ------------------------- |
| `page`     | query | int  | `1`     | `>= 1`  | 1-based page index.       |
| `per_page` | query | int  | `25`    | `1…100` | Number of items per page. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "email": "admin@ellanetworks.com",
                "role_id": 1,
                        "password_set": true,
                "oidc_linked": false
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create a User

This path creates a new user.

| Method | Path            |
| ------ | --------------- |
| POST   | `/api/v1/users` |

### Parameters

- `email` (string): The email address.
- `password` (string, optional): The password, 12 to 72 bytes. The user has no password when absent.
- `role_id` (int): The role: `1` Admin, `2` Read Only, `3` Network Manager, `4` Auditor.

### Sample Response

```json
{
    "result": {
        "message": "User created successfully"
    }
}
```

## Get a User

This path returns the details of a specific user.

| Method | Path                    |
| ------ | ----------------------- |
| GET    | `/api/v1/users/{email}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "email": "admin@ellanetworks.com",
        "role_id": 1,
        "password_set": true,
        "oidc_linked": false
    }
}
```

## Update a User

This path updates the role of a user.

| Method | Path                    |
| ------ | ----------------------- |
| PUT    | `/api/v1/users/{email}` |

### Parameters

- `role_id` (int): The role.

### Sample Response

```json
{
    "result": {
        "message": "User updated successfully"
    }
}
```

## Delete a User

This path deletes a user.

| Method | Path                    |
| ------ | ----------------------- |
| DELETE | `/api/v1/users/{email}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "User deleted successfully"
    }
}
```

## Set a User's Password

This path sets the password of a user.

| Method | Path                             |
| ------ | -------------------------------- |
| PUT    | `/api/v1/users/{email}/password` |

### Parameters

- `password` (string): The new password, 12 to 72 bytes.

### Sample Response

```json
{
    "result": {
        "message": "Password updated successfully"
    }
}
```

## Remove a User's Password

This path removes the password of a user.

| Method | Path                             |
| ------ | -------------------------------- |
| DELETE | `/api/v1/users/{email}/password` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "Password removed successfully"
    }
}
```

## Unlink a User

This path unlinks a user from their account at the identity provider.

| Method | Path                         |
| ------ | ---------------------------- |
| DELETE | `/api/v1/users/{email}/oidc` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "User unlinked successfully"
    }
}
```

## List a User's API Tokens

This path returns the API tokens of a user.

| Method | Path                               |
| ------ | ---------------------------------- |
| GET    | `/api/v1/users/{email}/api-tokens` |

### Query Parameters

| Name       | In    | Type | Default | Allowed | Description               |
| ---------- | ----- | ---- | ------- | ------- | ------------------------- |
| `page`     | query | int  | `1`     | `>= 1`  | 1-based page index.       |
| `per_page` | query | int  | `25`    | `1…100` | Number of items per page. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "id": "a1b2c3d4e5f6",
                "name": "monitoring",
                "created_at": "2026-12-12T15:53:00.192Z",
                "expires_at": "2027-12-12T00:00:00Z",
                "last_used_at": "2026-12-12T16:00:00Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create an API Token for a User

This path creates an API token for a user. The token is returned once.

| Method | Path                               |
| ------ | ---------------------------------- |
| POST   | `/api/v1/users/{email}/api-tokens` |

### Parameters

- `name` (string): The name of the API token.
- `expires_at` (string, optional): The expiry time, in RFC 3339. The token does not expire when absent.

### Sample Response

```json
{
    "result": {
        "token": "ellaesim_a1b2c3d4e5f6_s3cr3t"
    }
}
```

## Delete a User's API Token

This path deletes an API token of a user.

| Method | Path                                    |
| ------ | --------------------------------------- |
| DELETE | `/api/v1/users/{email}/api-tokens/{id}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "API token deleted successfully"
    }
}
```
