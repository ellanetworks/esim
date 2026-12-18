---
description: RESTful API reference for initializing Ella SM-DP+.
---

# Initialize

Initialization creates the first user of Ella SM-DP+.

## Initialize Ella SM-DP+

This path creates the first user, an Admin, and logs it in.

| Method | Path           |
| ------ | -------------- |
| POST   | `/api/v1/init` |

### Request Body

| Field      | Type   | Required | Description |
| ---------- | ------ | -------- | ----------- |
| `email`    | string | Yes      | Email address. |
| `password` | string | Yes      | Password. |

### Response Fields

| Field     | Type   | Description |
| --------- | ------ | ----------- |
| `message` | string | `System initialized successfully`. |
| `token`   | string | Access token, valid for 15 minutes. |

### Sample Request

```json
{
    "email": "admin@example.com",
    "password": "correct horse"
}
```

### Sample Response

```json
{
    "result": {
        "message": "System initialized successfully",
        "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    }
}
```
