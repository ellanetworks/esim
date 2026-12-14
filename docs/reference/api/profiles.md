---
description: RESTful API reference for managing profiles and their download orders.
---

# Profiles

A profile is the subscription of one subscriber, generated from a [profile type](profile_types.md). A download order lets one eUICC download a profile.

## List Profiles

This path returns the list of profiles.

| Method | Path               |
| ------ | ------------------ |
| GET    | `/api/v1/profiles` |

### Query Parameters

| Name           | In    | Type   | Default | Allowed                      | Description                         |
| -------------- | ----- | ------ | ------- | ---------------------------- | ----------------------------------- |
| `page`         | query | int    | `1`     | `>= 1`                       | 1-based page index.                 |
| `per_page`     | query | int    | `25`    | `1…100`                      | Number of items per page.           |
| `profile_type` | query | string |         |                              | Only the profiles of this type.     |
| `state`        | query | string |         | [A profile state](#profile-states) | Only the profiles in this state. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "iccid": "89001012345678900009",
                "imsi": "001010000000000",
                "mnc_length": 2,
                "profile_type": "ella-5g-ims",
                "msisdn": "15550100000",
                "ims_domain": "ims.example.com",
                "suci": { "key_id": 1, "public_key": "5a5a…5a", "routing_indicator": "0" },
                "state": "available",
                "created_at": "2026-12-12T15:53:00.194Z",
                "updated_at": "2026-12-12T15:53:00.194Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Create a Profile

This path creates a new profile.

| Method | Path               |
| ------ | ------------------ |
| POST   | `/api/v1/profiles` |

### Parameters

- `iccid` (string): The ICCID.
- `imsi` (string): The IMSI.
- `mnc_length` (int): The number of digits of the MNC in the IMSI.
- `profile_type` (string): The name of the profile type.
- `ki` (string): The subscriber key, 32 hexadecimal digits.
- `opc` (string): The operator variant key OPc, 32 hexadecimal digits.
- `last_used_sqn` (int, optional): The highest SQN already used for the subscriber. Defaults to `0`.
- `msisdn` (string, optional): The MSISDN. Required when the profile type has an ISIM.
- `ims_domain` (string, optional): The IMS home network domain name.
- `suci` (object, optional): The home network public key: `key_id` (int), `public_key` (string, hexadecimal) and `routing_indicator` (string).
- `pin1` (string, optional): PIN1. Defaults to `0000`.
- `puk1`, `pin2`, `puk2`, `adm1` (string, optional): Generated when absent.

### Sample Response

```json
{
    "result": {
        "message": "Profile created successfully"
    }
}
```

## Get a Profile

This path returns the details of a specific profile.

| Method | Path                       |
| ------ | -------------------------- |
| GET    | `/api/v1/profiles/{iccid}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "iccid": "89001012345678900009",
        "imsi": "001010000000000",
        "mnc_length": 2,
        "profile_type": "ella-5g-ims",
        "msisdn": "15550100000",
        "ims_domain": "ims.example.com",
        "suci": { "key_id": 1, "public_key": "5a5a…5a", "routing_indicator": "0" },
        "state": "available",
        "created_at": "2026-12-12T15:53:00.194Z",
        "updated_at": "2026-12-12T15:53:00.194Z"
    }
}
```

## Delete a Profile

This path deletes a profile.

| Method | Path                       |
| ------ | -------------------------- |
| DELETE | `/api/v1/profiles/{iccid}` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "message": "Profile deleted successfully"
    }
}
```

## Get a Profile's Codes

This path returns the PIN, PUK and ADM codes of a profile.

| Method | Path                             |
| ------ | -------------------------------- |
| GET    | `/api/v1/profiles/{iccid}/codes` |

### Parameters

| Name     | In    | Type   | Description                |
| -------- | ----- | ------ | -------------------------- |
| `reason` | query | string | Why the value is read.     |

### Sample Response

```json
{
    "result": {
        "pin1": "0000",
        "puk1": "71705893",
        "pin2": "4525",
        "puk2": "14420475",
        "adm1": "03039924"
    }
}
```

## Create a Download Order

This path releases a profile for download.

| Method | Path                             |
| ------ | -------------------------------- |
| POST   | `/api/v1/profiles/{iccid}/order` |

### Parameters

- `eid` (string, optional): The EID of the only eUICC that may download the profile.
- `confirmation_code` (string, optional): The code the end user enters to download the profile.
- `expires_at` (string, optional): The RFC 3339 time at which the order expires, in the future. Downloads of an expired order fail with `8.8.5` `4.10`. Default: the order does not expire.

### Sample Response

```json
{
    "result": {
        "iccid": "89001012345678900025",
        "eid": "89049032123451234512345678901235",
        "confirmation_code_required": false,
        "state": "released",
        "download_attempts": 0,
        "created_at": "2026-12-12T15:53:00.204Z",
        "expires_at": "2026-12-19T15:53:00.000Z",
        "smds_event_registered": false,
        "matching_id": "34VG9-BE77X-PMKOG-6GAHY",
        "activation_code": "LPA:1$smdp.example.com$34VG9-BE77X-PMKOG-6GAHY"
    }
}
```

## Get a Download Order

This path returns the download order of a profile.

| Method | Path                             |
| ------ | -------------------------------- |
| GET    | `/api/v1/profiles/{iccid}/order` |

### Parameters

None

### Sample Response

```json
{
    "result": {
        "iccid": "89001012345678900025",
        "eid": "89049032123451234512345678901235",
        "confirmation_code_required": false,
        "state": "downloaded",
        "download_attempts": 1,
        "created_at": "2026-12-12T15:53:00.204Z",
        "expires_at": "2026-12-19T15:53:00.000Z",
        "es2plus_client": "operator",
        "smds_address": "smds.example.com",
        "smds_event_registered": true
    }
}
```

## Get an Activation Code

This path returns the activation code of the download order of a profile.

| Method | Path                                             |
| ------ | ------------------------------------------------ |
| GET    | `/api/v1/profiles/{iccid}/order/activation-code` |

### Parameters

| Name     | In    | Type   | Description                |
| -------- | ----- | ------ | -------------------------- |
| `reason` | query | string | Why the value is read.     |

### Sample Response

```json
{
    "result": {
        "matching_id": "34VG9-BE77X-PMKOG-6GAHY",
        "activation_code": "LPA:1$smdp.example.com$34VG9-BE77X-PMKOG-6GAHY"
    }
}
```

## Cancel a Download Order

This path cancels the download order of a profile.

| Method | Path                             |
| ------ | -------------------------------- |
| DELETE | `/api/v1/profiles/{iccid}/order` |

### Query Parameters

| Name          | In    | Type   | Default     | Allowed                      | Description                              |
| ------------- | ----- | ------ | ----------- | ---------------------------- | ---------------------------------------- |
| `final_state` | query | string | `available` | `available`, `unavailable`   | The state of the profile after cancelling. |

### Sample Response

```json
{
    "result": {
        "message": "Download order cancelled successfully"
    }
}
```

## List a Profile's ES2+ Notifications

This path returns the download progress notifications of a profile to the ES2+ client.

| Method | Path                                             |
| ------ | ------------------------------------------------ |
| GET    | `/api/v1/profiles/{iccid}/es2plus-notifications` |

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
                "notification_point_id": 3,
                "status": "Executed-Success",
                "state": "delivered",
                "attempts": 1,
                "created_at": "2026-12-12T15:54:10.120Z",
                "delivered_at": "2026-12-12T15:54:10.310Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Profile States

The states of a profile, from creation to installation.

| State         | Description |
| ------------- | ----------- |
| `available`   | No download order. |
| `allocated`   | Reserved for a download order. |
| `linked`      | Reserved and bound to an EID. |
| `confirmed`   | Reserved and confirmed, not yet released. |
| `released`    | Ready for download. |
| `downloaded`  | Delivered to the eUICC. |
| `installed`   | Installed on the eUICC. |
| `error`       | The download failed. |
| `unavailable` | Cannot be ordered again. |
