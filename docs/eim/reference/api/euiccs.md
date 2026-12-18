---
description: RESTful API reference for managing the eUICCs of Ella eIM.
---

# eUICCs

An eUICC is the eSIM chip of an IoT device. Ella eIM serves only the eUICCs registered here.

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
| `eid`      | query | string |         | 1 to 32 digits | Only the eUICCs whose EID starts with these digits. |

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
                "updated_at": "2026-12-17T21:11:27.884Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Register an eUICC

This path registers an eUICC that has the eIM Configuration Data of this eIM. See [`eim config-data export`](../cli.md#eim-config-data-export).

| Method | Path             |
| ------ | ---------------- |
| POST   | `/api/v1/euiccs` |

### Parameters

- `eid` (string): The EID, 32 digits.
- `counter_value` (int, optional): The `counterValue` in the eIM Configuration Data on the eUICC, from `0` to `8388606`. Default `0`.
- `euicc_certificate` (string, optional): The PEM certificate of the eUICC. Given with `eum_certificate`.
- `eum_certificate` (string, optional): The PEM certificate of the EUM. Given with `euicc_certificate`.

The certificates must chain to a CI of `trust.ci_certificates` in the [configuration file](../config_file.md), and carry the EID. Without them, Ella eIM asks the IPA for them at its first poll.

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
        "updated_at": "2026-12-17T21:09:34.260Z"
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
        "last_seen_at": "2026-12-17T21:14:02.118Z"
    }
}
```

## Delete an eUICC

This path deletes an eUICC and its packages. It is refused with `409` while a PSMO or eCO package of the eUICC is queued, delivered, or waits for the verification of its result.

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

## eUICC Fields

The fields of an eUICC.

| Field               | Type   | Description |
| ------------------- | ------ | ----------- |
| `eid`               | string | EID. |
| `counter_value`     | int    | The `counterValue` of the last eUICC Package signed for the eUICC. |
| `max_counter_value` | int    | The highest `counterValue` the eIM uses for the eUICC. |
| `association_token` | int    | The association token of the eIM on the eUICC. Absent when none. |
| `euicc_certificate` | string | PEM certificate of the eUICC. Absent until known. |
| `eum_certificate`   | string | PEM certificate of the EUM. Absent until known. |
| `euicc_info1`       | string | DER `EUICCInfo1`, in base64. Absent until the IPA sends it. |
| `euicc_info2`       | string | DER `EUICCInfo2`, in base64. Absent until the IPA sends it. |
| `ipa_capabilities`  | string | DER `IpaCapabilities`, in base64. Absent until the IPA sends them. |
| `max_package_size`  | int    | The largest eUICC Package the eUICC accepts, in bytes. `0` when unknown. |
| `last_seq_number`   | int    | The highest sequence number received from the eUICC. |
| `created_at`        | string | RFC 3339 time of the registration. |
| `updated_at`        | string | RFC 3339 time of the last change. |
| `last_seen_at`      | string | RFC 3339 time the IPA last contacted the eIM. Absent until then. |
