---
description: RESTful API reference for managing the eUICCs of Ella eIM.
---

# eUICCs

An eUICC is the eSIM chip of an IoT device that Ella eIM manages.

## List eUICCs

This path returns the list of eUICCs, in the order of their EIDs.

| Method | Path             |
| ------ | ---------------- |
| GET    | `/api/v1/euiccs` |

### Query Parameters

| Name       | In    | Type   | Default | Allowed        | Description                                  |
| ---------- | ----- | ------ | ------- | -------------- | -------------------------------------------- |
| `page`     | query | int    | `1`     | `>= 1`         | 1-based page index.                          |
| `per_page` | query | int    | `25`    | `1…100`        | Number of items per page.                    |
| `eid`      | query | string |         | 1 to 32 digits | EID prefix.                                  |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "eid": "89049032123451234512345678901235",
                "counter_value": 2,
                "max_counter_value": 8388607,
                "max_package_size": 0,
                "last_seq_number": 0,
                "created_at": "2026-12-17T21:09:34.260Z",
                "updated_at": "2026-12-17T21:11:27.884Z",
                "associated": true
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Register an eUICC

This path registers an eUICC that has the eIM Configuration Data of this eIM.

| Method | Path             |
| ------ | ---------------- |
| POST   | `/api/v1/euiccs` |

### Parameters

- `eid` (string): The EID.
- `counter_value` (int, optional): The `counterValue` in the eIM Configuration Data on the eUICC. Default `0`.
- `euicc_certificate` (string, optional): The PEM certificate of the eUICC.
- `eum_certificate` (string, optional): The PEM certificate of the EUM.

### Sample Response

The response is the registered [eUICC](#euicc-fields), with status `201`.

```json
{
    "result": {
        "eid": "89049032123451234512345678901235",
        "counter_value": 0,
        "max_counter_value": 8388607,
        "max_package_size": 0,
        "last_seq_number": 0,
        "created_at": "2026-12-17T21:09:34.260Z",
        "updated_at": "2026-12-17T21:09:34.260Z",
        "associated": true
    }
}
```

## Get an eUICC

This path returns the details of a specific eUICC.

| Method | Path                   |
| ------ | ---------------------- |
| GET    | `/api/v1/euiccs/{eid}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "eid": "89049032123451234512345678901235",
        "counter_value": 2,
        "max_counter_value": 8388607,
        "euicc_certificate": "-----BEGIN CERTIFICATE-----\nMIIB8jCCAZmgAwIBAgIQ...\n-----END CERTIFICATE-----\n",
        "eum_certificate": "-----BEGIN CERTIFICATE-----\nMIICPDCCAeOgAwIBAgIQ...\n-----END CERTIFICATE-----\n",
        "euicc_info1": "vyBX...",
        "euicc_info2": "vyKC...",
        "ipa_capabilities": "MAeAAgeA",
        "max_package_size": 0,
        "last_seq_number": 3,
        "created_at": "2026-12-17T21:09:34.260Z",
        "updated_at": "2026-12-17T21:14:02.118Z",
        "last_seen_at": "2026-12-17T21:14:02.118Z",
        "associated": true
    }
}
```

## Delete an eUICC

This path deletes an eUICC and its packages.

| Method | Path                   |
| ------ | ---------------------- |
| DELETE | `/api/v1/euiccs/{eid}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "eUICC deleted successfully"
    }
}
```

## Get the Profiles of an eUICC

This path returns the profiles Ella eIM knows to be on an eUICC.

| Method | Path                            |
| ------ | ------------------------------- |
| GET    | `/api/v1/euiccs/{eid}/profiles` |

### Parameters

None

### Response Fields

| Field       | Type   | Description |
| ----------- | ------ | ----------- |
| `listed_at` | string | RFC 3339 time of the last unfiltered `listProfileInfo` result. |
| `profiles`  | array  | The [profiles](#profile-fields). |

### Sample Response

```json
{
    "result": {
        "listed_at": "2026-12-17T21:10:02.511Z",
        "profiles": [
            {
                "iccid": "8929901012345678905",
                "isdp_aid": "A0000005591010FFFFFFFF8900001100",
                "state": "enabled",
                "class": "operational",
                "name": "ella-lte",
                "service_provider_name": "Ella",
                "fallback_attribute": false,
                "updated_at": "2026-12-17T21:10:02.511Z",
                "source": "list",
                "source_package_id": 1,
                "pending": []
            }
        ]
    }
}
```

### Profile Fields

| Field                   | Type    | Description |
| ----------------------- | ------- | ----------- |
| `iccid`                 | string  | ICCID. |
| `isdp_aid`              | string  | AID of the ISD-P, in hexadecimal. |
| `state`                 | string  | `enabled` or `disabled`. |
| `class`                 | string  | `test`, `provisioning` or `operational`. |
| `name`                  | string  | Profile name. |
| `service_provider_name` | string  | Service provider name. |
| `nickname`              | string  | Profile nickname. |
| `fallback_attribute`    | boolean | Whether the profile has the fallback attribute. |
| `fallback_allowed`      | boolean | Whether the profile allows the fallback attribute. |
| `ecall_indication`      | boolean | Whether the profile is an eCall profile. |
| `updated_at`            | string  | RFC 3339 time of the last change. |
| `source`                | string  | The last evidence that changed the profile: `list`, a `listProfileInfo` result, `result`, another PSMO result, or `download`, a Profile Installation Result. |
| `source_package_id`     | int     | ID of the package of that evidence. |
| `pending`               | array   | The queued, delivered or running PSMO packages that target the profile, each with `package_id`, `operation` and `state`. |

## eUICC Fields

The fields of an eUICC.

| Field               | Type   | Description |
| ------------------- | ------ | ----------- |
| `eid`               | string | EID. |
| `counter_value`     | int    | The `counterValue` of the last eUICC Package signed for the eUICC. |
| `max_counter_value` | int    | The highest `counterValue` the eIM uses for the eUICC. |
| `association_token` | int    | The association token of the eIM on the eUICC. |
| `euicc_certificate` | string | PEM certificate of the eUICC. |
| `eum_certificate`   | string | PEM certificate of the EUM. |
| `euicc_info1`       | string | DER `EUICCInfo1`, in base64. |
| `euicc_info2`       | string | DER `EUICCInfo2`, in base64. |
| `ipa_capabilities`  | string | DER `IpaCapabilities`, in base64. |
| `max_package_size`  | int    | The largest eUICC Package the eUICC accepts, in bytes. `0` when unknown. |
| `last_seq_number`   | int    | The highest sequence number received from the eUICC. |
| `created_at`        | string | RFC 3339 time of the registration. |
| `updated_at`        | string | RFC 3339 time of the last change. |
| `last_seen_at`      | string | RFC 3339 time the IPA last contacted the eIM. |
| `associated`        | boolean | Whether the eUICC still holds this eIM. |
| `disassociated_at`  | string | RFC 3339 time the eIM recorded that the eUICC deleted it. |
