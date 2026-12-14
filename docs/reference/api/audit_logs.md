---
description: RESTful API reference for audit logs.
---

# Audit Logs

In addition to system logs output, Ella eSIM exposes audit logs through its API.

Admin and Auditor can list audit logs and get the retention policy. Only Auditor can update the retention policy.

## List Audit Logs

This path returns the list of audit logs, newest first.

| Method | Path                 |
| ------ | -------------------- |
| GET    | `/api/v1/logs/audit` |

### Query Parameters

| Name       | In    | Type   | Default | Allowed | Description                                                                 |
| ---------- | ----- | ------ | ------- | ------- | --------------------------------------------------------------------------- |
| `page`     | query | int    | `1`     | `>= 1`  | 1-based page index.                                                         |
| `per_page` | query | int    | `25`    | `1…100` | Number of items per page.                                                   |
| `user`     | query | string | —       | —       | Filter audit logs by user email. When omitted, all audit logs are returned.  |
| `action`   | query | string | —       | —       | Filter audit logs by action identifier (e.g. `create_profile`, `auth_login`). When omitted, all actions are returned. |
| `start`    | query | string | —       | —       | Inclusive lower bound, RFC3339 (e.g. `2006-01-02T15:04:05Z`). Unbounded when omitted. |
| `end`      | query | string | —       | —       | Exclusive upper bound, RFC3339. Unbounded when omitted.                      |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "id": "1",
                "timestamp": "2026-12-12T16:58:00.810Z",
                "level": "INFO",
                "user": "admin@example.com",
                "action": "create_user",
                "ip": "127.0.0.1",
                "details": "User noc@example.com created with role 2"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Get Audit Log Retention Policy

This path returns the current audit log retention policy.

| Method | Path                           |
| ------ | ------------------------------ |
| GET    | `/api/v1/logs/audit/retention` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "days": 7
    }
}
```

## Update Audit Log Retention Policy

This path updates the audit log retention policy.

| Method | Path                           |
| ------ | ------------------------------ |
| PUT    | `/api/v1/logs/audit/retention` |

### Parameters

- `days` (integer): The number of days to retain audit logs, from 1 to 3650.

### Sample Response

```json
{
    "result": {
        "message": "Audit log retention policy updated successfully"
    }
}
```
