---
description: RESTful API reference for viewing the status and health of Ella SM-DP+.
---

# Status

The status is the version, configuration summary and health of Ella SM-DP+.

## Get the Status

This path returns the version and configuration summary of Ella SM-DP+.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/status` |

### Response Fields

| Field         | Type    | Description |
| ------------- | ------- | ----------- |
| `version`     | string  | Version. |
| `revision`    | string  | Git commit of the build. |
| `initialized` | boolean | Whether the first user exists. |
| `encryption_key` | string | Where the [encryption key](../../explanation/encryption_at_rest.md#the-encryption-key) is: `file`, a key file, or `pkcs11`, an HSM. |
| `encryption_locked` | boolean | Whether Ella SM-DP+ is [locked](../../explanation/encryption_at_rest.md#locked-state). |
| `smdp_address` | string | SM-DP+ address. |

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

This path returns whether Ella SM-DP+ is running.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/livez`  |

## Check Readiness

This path returns whether Ella SM-DP+ is ready to serve requests.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/readyz` |

### Checks

| Name         | Passes when |
| ------------ | ----------- |
| `database`   | The database answers. |
| `encryption` | Ella SM-DP+ unlocked its [encryption keys](../../explanation/encryption_at_rest.md#locked-state). |

### Response Fields

| Field             | Type    | Description |
| ----------------- | ------- | ----------- |
| `ready`           | boolean | Whether every check passes. |
| `checks`          | array   | The checks, in order. |
| `checks[].name`   | string  | Name of the check. |
| `checks[].ok`     | boolean | Whether it passes. |
| `checks[].detail` | string  | Why it fails. |
