---
description: RESTful API reference for queuing, listing and cancelling the eIM Packages of Ella eIM.
---

# Packages

An eIM Package is a signed request that Ella eIM queues for one eUICC. The IPA of the device fetches it at its next poll, and returns the result.

## Queue PSMOs

This path signs Profile State Management Operations (PSMOs) into one eUICC Package and queues it for the eUICC.

| Method | Path                         |
| ------ | ---------------------------- |
| POST   | `/api/v1/euiccs/{eid}/psmos` |

### Parameters

- `psmos` (array): 1 to 32 PSMOs, run in order. Each PSMO has exactly one of:
    - `enable` (object): Enables a profile.
        - `iccid` (string): The ICCID.
        - `rollback` (boolean, optional): Lets the IPA roll back to the previous profile if the new one fails to provide connectivity. Default `false`.
    - `disable` (object): Disables a profile: `iccid` (string).
    - `delete` (object): Deletes a profile: `iccid` (string).
    - `list_profile_info` (object): Lists profiles. At most one of:
        - `iccid` (string, optional): Only this profile.
        - `isdp_aid` (string, optional): Only the profile of this ISD-P AID, 5 to 16 bytes in hexadecimal.
        - `profile_class` (string, optional): Only the profiles of this class: `test`, `provisioning` or `operational`.

        And:

        - `tags` (string, optional): The tags of the profile fields to return, in hexadecimal. Default: the fields of SGP.32.
    - `get_rat` (object): Returns the Rules Authorisation Table. Empty.
    - `configure_immediate_enable` (object): Configures the immediate enable of downloaded profiles.
        - `immediate_enable` (boolean, optional): Default `false`.
        - `default_smdp_oid` (string, optional): The OID of the default SM-DP+.
        - `default_smdp_address` (string, optional): The address of the default SM-DP+.
    - `set_fallback_attribute` (object): Sets the fallback attribute on a profile: `iccid` (string).
    - `unset_fallback_attribute` (object): Removes the fallback attribute. Empty.
    - `set_default_dp_address` (object): Sets the default SM-DP+ address of the eUICC: `address` (string).

A package holds at most one `enable` and one `disable`, and no `list_profile_info` after an `enable`, `disable` or `delete`. An ICCID is 18 to 20 digits that start with `89`.

### Sample Request

```json
{
    "psmos": [
        { "enable": { "iccid": "8929901012345678905", "rollback": true } }
    ]
}
```

### Sample Response

The response is the queued [package](#package-fields), with status `201`.

```json
{
    "result": {
        "id": 1,
        "eid": "89049032123451234512345678901235",
        "kind": "psmo",
        "state": "queued",
        "counter_value": 1,
        "transaction_id": "3077D2E298B0E98F0CCB62084C0CD607",
        "deliveries": 0,
        "created_by": "admin@example.com",
        "created_at": "2026-12-17T21:09:34.264Z",
        "updated_at": "2026-12-17T21:09:34.264Z"
    }
}
```

## Queue eCOs

This path signs eIM Configuration Operations (eCOs) into one eUICC Package and queues it for the eUICC. Requires Admin.

| Method | Path                        |
| ------ | --------------------------- |
| POST   | `/api/v1/euiccs/{eid}/ecos` |

### Parameters

- `ecos` (array): 1 to 32 eCOs, run in order. Each eCO has exactly one of:
    - `add_eim` (object): Adds an eIM to the eUICC. The [eIM fields](#eim-fields), with `eim_id`, `counter_value`, and `eim_public_key` or `eim_certificate`. `eim_fqdn` is required unless `eim_id_type` is `fqdn`.
    - `update_eim` (object): Updates an eIM on the eUICC. The [eIM fields](#eim-fields), with `eim_id` and at least one other, without `association_token`. Cannot change the key of this eIM.
    - `delete_eim` (object): Deletes an eIM from the eUICC: `eim_id` (string).
    - `list_eim` (object): Lists the eIMs of the eUICC. Empty.

### eIM Fields

The fields of an eIM in `add_eim` and `update_eim`.

| Field                       | Type    | Description |
| --------------------------- | ------- | ----------- |
| `eim_id`                    | string  | The eIM identifier, 1 to 128 characters. |
| `eim_id_type`               | string  | `oid`, `fqdn` or `proprietary`. |
| `eim_fqdn`                  | string  | The FQDN the IPA reaches the eIM at. Absent when `eim_id_type` is `fqdn`. |
| `counter_value`             | int     | The first `counterValue` the eIM uses, `0` or more. |
| `association_token`         | boolean | `add_eim` only. Asks the eUICC to generate an association token. Default `false`. |
| `eim_public_key`            | string  | The PEM public key of the eIM. |
| `eim_certificate`           | string  | The PEM certificate of the eIM. |
| `trusted_eim_public_key_tls`| string  | The PEM public key the IPA trusts for the TLS server of the eIM. |
| `trusted_certificate_tls`   | string  | The PEM certificate the IPA trusts for the TLS server of the eIM. |
| `eim_supported_protocols`   | array   | `retrieve_https`, `retrieve_coaps`, `inject_https`, `inject_coaps` or `proprietary`. |
| `euicc_ci_pkid`             | string  | The SubjectKeyIdentifier of the CI the eUICC uses for this eIM, in hexadecimal. |
| `indirect_profile_download` | boolean | The eIM supports indirect profile download. Default `false`. |

### Sample Request

```json
{
    "ecos": [
        { "list_eim": {} }
    ]
}
```

### Sample Response

```json
{
    "result": {
        "id": 3,
        "eid": "89049032123451234512345678901235",
        "kind": "eco",
        "state": "queued",
        "counter_value": 2,
        "transaction_id": "74BE86AA0148D608AA99A85D8BA998A2",
        "deliveries": 0,
        "created_by": "admin@example.com",
        "created_at": "2026-12-17T21:11:27.884Z",
        "updated_at": "2026-12-17T21:11:27.884Z"
    }
}
```

## List Packages

This path returns the list of packages, newest first.

| Method | Path               |
| ------ | ------------------ |
| GET    | `/api/v1/packages` |

### Query Parameters

| Name       | In    | Type   | Default | Allowed                          | Description                     |
| ---------- | ----- | ------ | ------- | -------------------------------- | ------------------------------- |
| `page`     | query | int    | `1`     | `>= 1`                           | 1-based page index.             |
| `per_page` | query | int    | `25`    | `1…100`                          | Number of items per page.       |
| `eid`      | query | string |         | 32 digits                        | Only the packages of this eUICC. |
| `state`    | query | string |         | [A package state](#package-states) | Only the packages in this state. |
| `kind`     | query | string |         | [A package kind](#package-kinds) | Only the packages of this kind. |

### Sample Response

```json
{
    "result": {
        "items": [
            {
                "id": 1,
                "eid": "89049032123451234512345678901235",
                "kind": "psmo",
                "state": "done",
                "counter_value": 1,
                "transaction_id": "3077D2E298B0E98F0CCB62084C0CD607",
                "deliveries": 1,
                "created_by": "admin@example.com",
                "created_at": "2026-12-17T21:09:34.264Z",
                "updated_at": "2026-12-17T21:10:02.511Z",
                "delivered_at": "2026-12-17T21:10:01.932Z",
                "completed_at": "2026-12-17T21:10:02.511Z"
            }
        ],
        "page": 1,
        "per_page": 25,
        "total_count": 1
    }
}
```

## Get a Package

This path returns a package and the results the eUICC or IPA returned for it.

| Method | Path                    |
| ------ | ----------------------- |
| GET    | `/api/v1/packages/{id}` |

### Response Fields

The [package fields](#package-fields), and:

| Field     | Type   | Description |
| --------- | ------ | ----------- |
| `der`     | string | The package as sent to the IPA, DER in base64. |
| `results` | array  | The [results](#result-fields), oldest first. |

### Sample Response

```json
{
    "result": {
        "id": 1,
        "eid": "89049032123451234512345678901235",
        "kind": "psmo",
        "state": "done",
        "counter_value": 1,
        "transaction_id": "3077D2E298B0E98F0CCB62084C0CD607",
        "deliveries": 1,
        "created_by": "admin@example.com",
        "created_at": "2026-12-17T21:09:34.264Z",
        "updated_at": "2026-12-17T21:10:02.511Z",
        "delivered_at": "2026-12-17T21:10:01.932Z",
        "completed_at": "2026-12-17T21:10:02.511Z",
        "der": "v1GBjzBKgA9laW0uZXhhbXBsZS5jb21aEIkEkDISNFEjRRI0Vn...",
        "results": [
            {
                "id": 1,
                "kind": "euicc_package_result",
                "verified": true,
                "pending": false,
                "seq_number": 1,
                "received_at": "2026-12-17T21:10:02.511Z",
                "outcome": {
                    "status": "executed",
                    "seq_number": 1,
                    "commands": [
                        { "command": "enable", "ok": true, "code": 0 }
                    ]
                },
                "der": "v1KBnTCBmqBBgA9laW0uZXhhbXBsZS5jb22BAQGEEDB30uKY..."
            }
        ]
    }
}
```

## Cancel a Package

This path cancels a queued package, or a download that is delivered or running. A running download stops being relayed, and its session at the SM-DP+ times out. Other packages are refused with `409`. Cancelling an eCO package needs the Admin role.

| Method | Path                           |
| ------ | ------------------------------ |
| POST   | `/api/v1/packages/{id}/cancel` |

### Parameters

None

### Sample Response

The response is the cancelled [package](#package-fields).

```json
{
    "result": {
        "id": 2,
        "eid": "89049032123451234512345678901235",
        "kind": "download",
        "state": "cancelled",
        "transaction_id": "316CD671B557783616A1CEB938A80383",
        "deliveries": 0,
        "created_by": "admin@example.com",
        "created_at": "2026-12-17T21:09:34.269Z",
        "updated_at": "2026-12-17T21:11:27.866Z",
        "completed_at": "2026-12-17T21:11:27.866Z"
    }
}
```

## Package Fields

The fields of a package.

| Field               | Type   | Description |
| ------------------- | ------ | ----------- |
| `id`                | int    | Package ID. |
| `eid`               | string | EID of the eUICC. |
| `kind`              | string | [Package kind](#package-kinds). |
| `state`             | string | [Package state](#package-states). |
| `counter_value`     | int    | The `counterValue` of the eUICC Package. Absent for `ipa_euicc_data` and `download`. |
| `transaction_id`    | string | The `eimTransactionId`, in hexadecimal. |
| `association_token` | int    | The association token the package is signed with. Absent when none. |
| `deliveries`        | int    | How many times the package was sent to the IPA. |
| `created_by`        | string | Email of the user who queued the package, or `system`. |
| `created_at`        | string | RFC 3339 time of the queuing. |
| `updated_at`        | string | RFC 3339 time of the last change. |
| `delivered_at`      | string | RFC 3339 time of the last delivery. Absent until then. |
| `completed_at`      | string | RFC 3339 time the package reached `done`, `failed` or `cancelled`. Absent until then. |

## Package Kinds

| Kind             | Description |
| ---------------- | ----------- |
| `psmo`           | An eUICC Package of PSMOs. |
| `eco`            | An eUICC Package of eCOs. |
| `ipa_euicc_data` | A request for the eUICC and IPA data, queued by Ella eIM. |
| `download`       | A profile download trigger. See [Downloads](downloads.md). |

## Package States

| State        | Description |
| ------------ | ----------- |
| `queued`     | Waits for the IPA. |
| `delivered`  | Sent to the IPA. |
| `running`    | A profile download is in progress. |
| `unverified` | Has a result whose signature waits for the eUICC certificates. |
| `done`       | Executed. |
| `failed`     | Refused, or a command failed. |
| `cancelled`  | Cancelled. |

## Result Fields

The fields of a result.

| Field         | Type    | Description |
| ------------- | ------- | ----------- |
| `id`          | int     | Result ID. |
| `kind`        | string  | `euicc_package_result`, `ipa_euicc_data` or `response_error`. |
| `verified`    | boolean | Ella eIM verified the signature of the eUICC. |
| `pending`     | boolean | The result waits for the eUICC certificates to be verified. |
| `seq_number`  | int     | Sequence number of the result. |
| `received_at` | string  | RFC 3339 time of receipt. |
| `outcome`     | object  | The [outcome](#outcome-fields). |
| `profiles`    | array   | The profiles of a verified `list_profile_info`, each with `iccid`, `isdp_aid`, `state` (`enabled`, `disabled`), `class` (`test`, `provisioning`, `operational`), `name`, `service_provider_name`, `nickname` and `fallback_attribute`. |
| `der`         | string  | The result as the eUICC or IPA sent it, DER in base64. |

### Outcome Fields

| Field               | Type   | Description |
| ------------------- | ------ | ----------- |
| `status`            | string | `executed`, `error_signed`, `error_unsigned`, `ipa_euicc_data`, `ipa_euicc_data_error`, `response_error`, `unverified`, `invalid_signature`, `discarded`, `installed` or `download_failed`. |
| `error_code`        | int    | Error code of the eUICC or IPA. |
| `seq_number`        | int    | Sequence number. |
| `association_token` | int    | Association token. |
| `commands`          | array  | One per command: `command`, `ok`, `code` (`0` is ok), and `association_token` for `addEim`, `profiles` (count) for `listProfileInfo`, `eim_ids` for `listEim`. |
| `mode`              | string | Downloads only. `direct` or `indirect`. |
| `iccid`             | string | Downloads only. ICCID of the installed profile. |
| `transaction_id`    | string | Downloads only. RSP session `transactionId`, in hexadecimal. |
| `smdp_address`      | string | Downloads only. SM-DP+ address. |
| `detail`            | string | Details of a failure. |
