---
description: RESTful API reference for viewing the status and health of Ella eSIM.
---

# Status

## Get the Status

This path returns the version and configuration summary of Ella eSIM.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/status` |

### Response Fields

| Field         | Type    | Description |
| ------------- | ------- | ----------- |
| `version`     | string  | Version. |
| `revision`    | string  | Git commit of the build. Empty in development builds. |
| `initialized` | boolean | Whether the first user exists. See [Initialize](initialize.md). |
| `encryption_key` | string | Where the [encryption key](../../explanation/encryption_at_rest.md#the-encryption-key) is: `file`, a key file, or `pkcs11`, an HSM. The `encryption.key.type` of the [configuration file](../config_file.md). |
| `encryption_locked` | boolean | Whether Ella eSIM is [locked](../../explanation/encryption_at_rest.md#locked-state): it cannot use its encryption key. |
| `smdp_address` | string | SM-DP+ address, the `smdp.address` of the [configuration file](../config_file.md). Empty when not configured. |

### Sample Response

```json
{
    "result": {
        "version": "v0.0.1",
        "revision": "",
        "initialized": true,
        "encryption_key": "file",
        "encryption_locked": false,
        "smdp_address": "smdp.example.com"
    }
}
```

## Check Liveness

This path answers `204 No Content` while Ella eSIM runs.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/livez`  |

## Check Readiness

This path returns whether Ella eSIM is ready to serve requests.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/readyz` |

### Checks

The checks of the readiness path.

| Name         | Passes when |
| ------------ | ----------- |
| `database`   | The database answers. |
| `encryption` | Ella eSIM unlocked its [encryption keys](../../explanation/encryption_at_rest.md#locked-state). |

### Response Fields

| Field             | Type    | Description |
| ----------------- | ------- | ----------- |
| `ready`           | boolean | Whether every check passes. |
| `checks`          | array   | The checks, in order. |
| `checks[].name`   | string  | Name of the check. |
| `checks[].ok`     | boolean | Whether it passes. |
| `checks[].detail` | string  | Why it fails. Empty when it passes. |
