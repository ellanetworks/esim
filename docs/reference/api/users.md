---
description: RESTful API reference for managing the users and API tokens of Ella eSIM.
---

# Users

## Paths

| Method | Path | Role | Description |
| ------ | ---- | ---- | ----------- |
| GET    | `/api/v1/users/me` | Any | Get my user. |
| PUT    | `/api/v1/users/me/password` | Any | Change my password. |
| GET    | `/api/v1/users/me/api-tokens` | Any | List my API tokens. |
| POST   | `/api/v1/users/me/api-tokens` | Any | Create an API token. |
| DELETE | `/api/v1/users/me/api-tokens/{id}` | Any | Delete an API token. |
| GET    | `/api/v1/users` | Admin | List users. |
| POST   | `/api/v1/users` | Admin | Create a user. |
| GET    | `/api/v1/users/{email}` | Admin | Get a user. |
| PUT    | `/api/v1/users/{email}` | Admin | Change the role of a user. |
| DELETE | `/api/v1/users/{email}` | Admin | Delete a user. |
| PUT    | `/api/v1/users/{email}/password` | Admin | Set the password of a user. |
| DELETE | `/api/v1/users/{email}/password` | Admin | Remove the password of a user. |
| GET    | `/api/v1/users/{email}/api-tokens` | Admin | List the API tokens of a user. |
| POST   | `/api/v1/users/{email}/api-tokens` | Admin | Create an API token for a user. |
| DELETE | `/api/v1/users/{email}/api-tokens/{id}` | Admin | Delete an API token of a user. |

List paths take the `page` (default `1`) and `per_page` (default `25`) query parameters, and return `items`, `page`, `per_page` and `total_count`.

## User

A user is a person who logs in to Ella eSIM, with a role.

| Field          | Type    | Description |
| -------------- | ------- | ----------- |
| `email`        | string  | Email address. |
| `role_id`      | int     | `1` Admin, `2` Read Only, `3` Network Manager. See [Roles](index.md#roles). |
| `role_pinned`  | boolean | The role is not updated from identity provider groups. |
| `password_set` | boolean | The user can log in with a password. |
| `oidc_linked`  | boolean | The user is linked to an account at the identity provider. |

## Create a User

This path creates a user.

### Request Body

| Field         | Type    | Required | Description |
| ------------- | ------- | -------- | ----------- |
| `email`       | string  | Yes      | Email address. |
| `password`    | string  | No       | Password. Without it, the user has no password. |
| `role_id`     | int     | Yes      | Role. |
| `role_pinned` | boolean | No       | Default `false`. |

## Change My Password

This path changes the password of the calling user.

### Request Body

| Field              | Type   | Required | Description |
| ------------------ | ------ | -------- | ----------- |
| `current_password` | string | Yes      | Current password. |
| `password`         | string | Yes      | New password. |

## Create an API Token

This path creates an API token and returns its secret.

### Request Body

| Field        | Type   | Required | Description |
| ------------ | ------ | -------- | ----------- |
| `name`       | string | Yes      | Name. |
| `expires_at` | string | No       | RFC 3339 time. Without it, the token does not expire. |

### Response Fields

| Field   | Type   | Description |
| ------- | ------ | ----------- |
| `token` | string | `ellaesim_`, the token ID, `_`, and the secret. Returned once. |

## API Token

An API token is a long-lived token of a user, for scripts and tools.

| Field          | Type   | Description |
| -------------- | ------ | ----------- |
| `id`           | string | Token ID. |
| `name`         | string | Name. |
| `created_at`   | string | Creation time. |
| `expires_at`   | string | Expiry time. Absent for a token that does not expire. |
| `last_used_at` | string | Last use, updated at most once a minute. Absent for a token never used. |
