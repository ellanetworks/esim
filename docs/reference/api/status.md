---
description: RESTful API reference for viewing the status and health of Ella eSIM.
---

# Status

## Get the Status

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/status` |

### Response Fields

| Field         | Type    | Description |
| ------------- | ------- | ----------- |
| `version`     | string  | Version. |
| `revision`    | string  | Git commit of the build. Empty in development builds. |
| `initialized` | boolean | Whether the first user exists. See [Initialize](initialize.md). |

### Sample Response

```json
{
    "result": {
        "version": "v0.0.1",
        "revision": "",
        "initialized": true
    }
}
```

## Check Liveness

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/livez`  |

It answers `204 No Content`.

## Check Readiness

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/readyz` |

### Checks

| Name       | Passes when |
| ---------- | ----------- |
| `database` | The database answers. |

### Response Fields

| Field             | Type    | Description |
| ----------------- | ------- | ----------- |
| `ready`           | boolean | Whether every check passes. |
| `checks`          | array   | The checks, in order. |
| `checks[].name`   | string  | Name of the check. |
| `checks[].ok`     | boolean | Whether it passes. |
| `checks[].detail` | string  | Why it fails. Empty when it passes. |
