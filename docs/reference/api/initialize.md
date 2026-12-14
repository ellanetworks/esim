---
description: RESTful API reference for initializing Ella eSIM.
---

# Initialize

This section describes the RESTful API for initializing Ella eSIM. Initialization consists of creating the first admin user. This user can then create other users and manage the system.

## Initialize Ella eSIM

This path creates the first user, an Admin, and logs it in.

| Method | Path           |
| ------ | -------------- |
| POST   | `/api/v1/init` |

### Request Body

| Field      | Type   | Required | Description |
| ---------- | ------ | -------- | ----------- |
| `email`    | string | Yes      | Email address. ASCII letters are stored in lower case. |
| `password` | string | Yes      | Password, 12 to 72 bytes. |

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
