# Status

The status is the version, configuration summary and health of Ella eIM.

## Get the Status

This path returns the version and configuration summary of Ella eIM.

| Method | Path |
| --- | --- |
| GET | `/api/v1/status` |

### Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `version` | string | Version. |
| `revision` | string | Git commit of the build. |
| `initialized` | boolean | Whether the first user exists. |
| `encryption_key` | string | Where the [encryption key](<https://docs.ellanetworks.com/esim/eim/explanation/encryption_at_rest/index.md#the-encryption-key>) is: `file`, a key file, or `pkcs11`, an HSM. |
| `encryption_locked` | boolean | Whether Ella eIM is [locked](<https://docs.ellanetworks.com/esim/eim/explanation/encryption_at_rest/index.md#locked-state>). |

### Sample Response

```
{
    "result": {
        "version": "v0.0.1",
        "revision": "",
        "initialized": true,
        "encryption_key": "file",
        "encryption_locked": false
    }
}
```

## Check Liveness

This path returns whether Ella eIM is running.

| Method | Path |
| --- | --- |
| GET | `/api/v1/livez` |

## Check Readiness

This path returns whether Ella eIM is ready to serve requests.

| Method | Path |
| --- | --- |
| GET | `/api/v1/readyz` |

### Checks

| Name | Passes when |
| --- | --- |
| `database` | The database answers. |
| `encryption` | Ella eIM unlocked its [encryption keys](<https://docs.ellanetworks.com/esim/eim/explanation/encryption_at_rest/index.md#locked-state>). |

### Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `ready` | boolean | Whether every check passes. |
| `checks` | array | The checks, in order. |
| `checks[].name` | string | Name of the check. |
| `checks[].ok` | boolean | Whether it passes. |
| `checks[].detail` | string | Why it fails. |
