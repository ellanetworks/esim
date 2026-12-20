# Encryption

The encryption keys encrypt the secrets of Ella eIM at rest.

## Rotate the Keys

This path rotates the [encryption keys](<https://docs.ellanetworks.com/esim/eim/explanation/encryption_at_rest/index.md#rotating-and-changing-the-key>).

| Method | Path |
| --- | --- |
| POST | `/api/v1/encryption/rotate` |

### Parameters

None

### Sample Response

```
{
    "result": {
        "message": "Encryption keys rotated"
    }
}
```
