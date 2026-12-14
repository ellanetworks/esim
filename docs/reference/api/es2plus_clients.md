---
description: RESTful API reference for managing ES2+ clients.
---

# ES2+ Clients

An ES2+ client is an operator system that calls the ES2+ interface of Ella eSIM.

## List ES2+ Clients

This path returns the list of ES2+ clients.

| Method | Path                      |
| ------ | ------------------------- |
| GET    | `/api/v1/es2plus-clients` |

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
                "name": "operator",
                "function_requester_identifier": "2.999.20",
                "trust_anchor": "-----BEGIN CERTIFICATE-----\nMIIBXTCCAQOgAwIBAgIBATAK...\n-----END CERTIFICATE-----\n",
                "notification_url": "https://es2.operator.example.com",
                "trust_anchor_subject": "CN=Operator CA",
                "trust_anchor_expires_at": "2030-01-02T03:04:05.000Z",
                "created_at": "2026-12-12T15:53:00.192Z",
                "updated_at": "2026-12-12T15:53:00.192Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create an ES2+ Client

This path creates a new ES2+ client.

| Method | Path                      |
| ------ | ------------------------- |
| POST   | `/api/v1/es2plus-clients` |

### Parameters

- `name` (string): The name of the ES2+ client.
- `function_requester_identifier` (string): The `functionRequesterIdentifier` of the operator, an OID.
- `trust_anchor` (string): The PEM certificate that issues the TLS certificates of the operator.
- `notification_url` (string, optional): The `https://` URL that receives the download progress notifications. Default: none.

### Sample Response

```json
{
    "result": {
        "message": "ES2+ client created successfully"
    }
}
```

## Get an ES2+ Client

This path returns the details of a specific ES2+ client.

| Method | Path                             |
| ------ | -------------------------------- |
| GET    | `/api/v1/es2plus-clients/{name}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "name": "operator",
        "function_requester_identifier": "2.999.20",
        "trust_anchor": "-----BEGIN CERTIFICATE-----\nMIIBXTCCAQOgAwIBAgIBATAK...\n-----END CERTIFICATE-----\n",
        "notification_url": "https://es2.operator.example.com",
        "trust_anchor_subject": "CN=Operator CA",
        "trust_anchor_expires_at": "2030-01-02T03:04:05.000Z",
        "created_at": "2026-12-12T15:53:00.192Z",
        "updated_at": "2026-12-12T15:53:00.192Z"
    }
}
```

## Update an ES2+ Client

This path updates an existing ES2+ client.

| Method | Path                             |
| ------ | -------------------------------- |
| PUT    | `/api/v1/es2plus-clients/{name}` |

### Parameters

The parameters of [Create an ES2+ Client](#create-an-es2-client), without `name`.

### Sample Response

```json
{
    "result": {
        "message": "ES2+ client updated successfully"
    }
}
```

## Delete an ES2+ Client

This path deletes an ES2+ client.

| Method | Path                             |
| ------ | -------------------------------- |
| DELETE | `/api/v1/es2plus-clients/{name}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "ES2+ client deleted successfully"
    }
}
```
