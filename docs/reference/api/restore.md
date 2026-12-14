---
description: RESTful API reference for managing database restores.
---

# Restore

Requires admin privileges and a [login](auth.md#log-in) session: API tokens are refused.

## Restore a Backup

This path restores the database from a backup file, uploaded as the request body.

The node keeps its audit logs. The backup's audit logs are not restored.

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
