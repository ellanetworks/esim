---
description: RESTful API reference for managing database restores.
---

# Restore

This path restores the database from a provided backup file. The backup file must be uploaded as the request body. Requires admin privileges and a [login](auth.md#log-in) session: API tokens are refused.

## Restore a Backup

| Method | Path              |
| ------ | ----------------- |
| POST   | `/api/v1/restore` |

### Parameters

- Request body (file): The backup file to restore the database from, with `Content-Type: application/gzip`. It must be a valid backup of the database.

### Sample Response

```json
{
    "result": {
        "message": "Backup restored successfully"
    }
}
```
