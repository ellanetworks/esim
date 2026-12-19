# API

The API is the RESTful HTTP interface for managing Ella eIM.

## Authentication

Requests send a token in the `Authorization` header:

```
Authorization: Bearer <token>
```

The token is an access token from [log in](<https://docs.ellanetworks.com/esim/eim/reference/api/auth/index.md#log-in>) or an [API token](<https://docs.ellanetworks.com/esim/eim/reference/api/users/index.md#create-an-api-token>).

### Roles

A role sets what a user can do.

| Role | `role_id` | Allows |
| --- | --- | --- |
| Admin | `1` | Everything, including [eCOs](<https://docs.ellanetworks.com/esim/eim/reference/api/packages/index.md#queue-ecos>). |
| Read Only | `2` | Viewing, and [exporting the eIM Configuration Data](<https://docs.ellanetworks.com/esim/eim/reference/api/identity/index.md#export-the-eim-configuration-data>). |
| Network Manager | `3` | Registering and deleting eUICCs, queuing PSMOs and downloads, and cancelling PSMO and download packages. |
| Auditor | `4` | Reading the audit logs. |

## Responses

Ella eIM's API responses are JSON objects. A successful response carries a `result`:

```
{
    "result": "Result content"
}
```

A failed response carries an `error`:

```
{
    "error": "Error message"
}
```

## OpenAPI Specification

This path returns the [OpenAPI 3.1](<https://spec.openapis.org/oas/v3.1.0>) specification of the API.

```
GET /api/v1/openapi.yaml
```

## Status codes

- 200 - Success.
- 201 - Created.
- 204 - No content.
- 400 - Bad request.
- 401 - Missing, invalid or expired token.
- 403 - Not allowed for the role or the token.
- 404 - Not found.
- 405 - Method not allowed.
- 409 - Conflict.
- 429 - Too many requests.
- 500 - Internal server error.
- 502 - Bad gateway.
- 503 - Not ready.
