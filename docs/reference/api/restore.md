---
description: RESTful API reference for managing database restores.
---

# Restore

A restore replaces the Ella SM-DP+ database with a backup.

## Restore a Backup

This path restores the database from a backup file.

| Method | Path              |
| ------ | ----------------- |
| POST   | `/api/v1/restore` |

### Parameters

- Request body (file): The backup file, with `Content-Type: application/gzip`.

### Sample Response

```json
{
    "result": {
        "message": "Backup restored successfully"
    }
}
```
