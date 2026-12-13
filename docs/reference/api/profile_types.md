---
description: RESTful API reference for managing profile types.
---

# Profile Types

A profile type is the template of the profiles Ella eSIM generates.

## List Profile Types

This path returns the list of profile types.

| Method | Path                    |
| ------ | ----------------------- |
| GET    | `/api/v1/profile-types` |

### Query Parameters

| Name       | In    | Type | Default | Allowed | Description               |
| ---------- | ----- | ---- | ------- | ------- | ------------------------- |
| `page`     | query | int  | `1`     | `>= 1`  | 1-based page index.       |
| `per_page` | query | int  | `25`    | `1…100` | Number of items per page. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "name": "ella-lte",
                "isim": false,
                "suci_protection_scheme": "none",
                "spn": "Ella",
                "smsc_address": "15550001000",
                "hplmnwact": [],
                "oplmnwact": [{ "mcc": "999", "mnc": "70", "access_technologies": ["ngran", "eutran"] }],
                "fplmn": [{ "mcc": "999", "mnc": "99" }],
                "usim_services": [],
                "isim_services": [],
                "pin": { "pin1_enabled": true, "pin_attempts": 3, "puk_attempts": 10 },
                "refuse_field_test_euiccs": false,
                "profile_count": 4,
                "created_at": "2026-12-12T15:53:00.192Z",
                "updated_at": "2026-12-12T15:53:00.192Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create a Profile Type

This path creates a new profile type.

| Method | Path                    |
| ------ | ----------------------- |
| POST   | `/api/v1/profile-types` |

### Parameters

- `name` (string): The name of the profile type.
- `isim` (boolean, optional): Whether the profile has an ISIM application.
- `suci_protection_scheme` (string): `none`, `null`, `profile_a` or `profile_b`.
- `spn` (string, optional): The service provider name.
- `smsc_address` (string): The SMS service centre address, an E.164 number without `+`.
- `hplmnwact` (array, optional): The home PLMNs, each with `mcc`, `mnc` and `access_technologies` (`ngran`, `eutran`).
- `oplmnwact` (array, optional): The operator controlled PLMNs, each with `mcc`, `mnc` and `access_technologies` (`ngran`, `eutran`).
- `fplmn` (array, optional): The forbidden PLMNs, each with `mcc` and `mnc`.
- `usim_services` (array, optional): Additional USIM service numbers.
- `isim_services` (array, optional): ISIM service numbers.
- `pin` (object): The PIN policy: `pin1_enabled` (boolean), `pin_attempts` (int) and `puk_attempts` (int).
- `refuse_field_test_euiccs` (boolean, optional): Whether downloads to Field-Test eUICCs, those with ppVersion `255.255.255`, are refused with `8.2.5` `4.3`. Default `false`.

### Sample Response

```json
{
    "result": {
        "message": "Profile type created successfully"
    }
}
```

## Get a Profile Type

This path returns the details of a specific profile type.

| Method | Path                           |
| ------ | ------------------------------ |
| GET    | `/api/v1/profile-types/{name}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "name": "ella-lte",
        "isim": false,
        "suci_protection_scheme": "none",
        "spn": "Ella",
        "smsc_address": "15550001000",
        "hplmnwact": [],
        "oplmnwact": [{ "mcc": "999", "mnc": "70", "access_technologies": ["ngran", "eutran"] }],
        "fplmn": [{ "mcc": "999", "mnc": "99" }],
        "usim_services": [],
        "isim_services": [],
        "pin": { "pin1_enabled": true, "pin_attempts": 3, "puk_attempts": 10 },
        "refuse_field_test_euiccs": false,
        "profile_count": 4,
        "created_at": "2026-12-12T15:53:00.192Z",
        "updated_at": "2026-12-12T15:53:00.192Z"
    }
}
```

## Update a Profile Type

This path updates an existing profile type.

| Method | Path                           |
| ------ | ------------------------------ |
| PUT    | `/api/v1/profile-types/{name}` |

### Parameters

The parameters of [Create a Profile Type](#create-a-profile-type), without `name`.

### Sample Response

```json
{
    "result": {
        "message": "Profile type updated successfully"
    }
}
```

## Delete a Profile Type

This path deletes a profile type.

| Method | Path                           |
| ------ | ------------------------------ |
| DELETE | `/api/v1/profile-types/{name}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "Profile type deleted successfully"
    }
}
```
