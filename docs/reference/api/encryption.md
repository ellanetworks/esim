---
description: RESTful API reference for the encryption keys of Ella SM-DP+.
---

# Encryption

The encryption keys encrypt the secrets of Ella SM-DP+ at rest.

## Rotate the Keys

This path rotates the [encryption keys](../../explanation/encryption_at_rest.md#rotating-and-changing-the-key).

| Method | Path                         |
| ------ | ---------------------------- |
| POST   | `/api/v1/encryption/rotate`  |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "Encryption keys rotated"
    }
}
```
