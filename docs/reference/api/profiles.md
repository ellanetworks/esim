---
description: RESTful API reference for the profiles of Ella eSIM and their download orders.
---

# Profiles

## Paths

| Method | Path | Role | Description |
| ------ | ---- | ---- | ----------- |
| GET    | `/api/v1/profiles` | Any | List profiles, in the order of their ICCIDs. |
| POST   | `/api/v1/profiles` | Admin, Network Manager | Create a profile. |
| GET    | `/api/v1/profiles/{iccid}` | Any | Get a profile. |
| DELETE | `/api/v1/profiles/{iccid}` | Admin, Network Manager | Delete a profile. |
| GET    | `/api/v1/profiles/{iccid}/codes` | Admin | Get the [codes](#profile-codes) of a profile. |
| GET    | `/api/v1/profiles/{iccid}/order` | Any | Get the download order of a profile. |
| GET    | `/api/v1/profiles/{iccid}/order/activation-code` | Admin, Network Manager | Get the [activation code](#activation-code) of the download order of a profile. |
| POST   | `/api/v1/profiles/{iccid}/order` | Admin, Network Manager | Create the download order of a profile. |
| DELETE | `/api/v1/profiles/{iccid}/order` | Admin, Network Manager | Cancel the download order of a profile. |

List paths take the `page` (default `1`) and `per_page` (default `25`) query parameters, and return `items`, `page`, `per_page` and `total_count`.

`GET /api/v1/profiles` also takes the `profile_type` and `state` query parameters: only the profiles of this profile type, or in this [state](#profile-state).

## Profile

A profile is the subscription of one subscriber, generated from a [profile type](profile_types.md).

| Field          | Type   | Description |
| -------------- | ------ | ----------- |
| `iccid`        | string | ICCID. |
| `imsi`         | string | IMSI. |
| `mnc_length`   | int    | Number of digits of the MNC in the IMSI. |
| `profile_type` | string | Name of the profile type. |
| `msisdn`       | string | MSISDN. |
| `ims_domain`   | string | IMS home network domain name. |
| `suci`         | object | [SUCI parameters](#suci-parameters). |
| `state`        | string | [State](#profile-state). Response only. |
| `created_at`   | string | Creation time. Response only. |
| `updated_at`   | string | Time of the last change. Response only. |

### SUCI Parameters

SUCI parameters are the home network public key and routing indicator of a profile.

| Field               | Type   | Description |
| ------------------- | ------ | ----------- |
| `key_id`            | int    | Home network public key identifier. |
| `public_key`        | string | Home network public key, in hexadecimal. |
| `routing_indicator` | string | Routing indicator. |

### Profile State

A profile state is the download state of a profile, as in SGP.22.

| State         | Description |
| ------------- | ----------- |
| `available`   | No download order. |
| `allocated`   | A download order is reserved for the profile. |
| `linked`      | A download order is reserved for the profile and bound to an EID. |
| `confirmed`   | A download order is reserved for the profile and has a confirmation code. |
| `released`    | A download order is ready for download. |
| `downloaded`  | A bound profile package was delivered. |
| `installed`   | The eUICC reported a successful installation. |
| `error`       | The download failed and the order is terminated. |
| `unavailable` | The profile cannot be ordered again. |

## Create a Profile

This path builds and stores the profile package of a subscriber.

### Request Body

The fields of the [profile](#profile), without `state`, `created_at` and `updated_at`, plus these.

| Field   | Type   | Description |
| ------- | ------ | ----------- |
| `ki`    | string | Subscriber key, 32 hexadecimal digits. |
| `opc`   | string | Operator variant key OPc, 32 hexadecimal digits. |
| `last_used_sqn` | int | Highest SQN already used for the subscriber, in decimal. Ella Core shows it in hexadecimal. Default `0`. |
| `pin1`  | string | PIN1. Default `0000`. |
| `puk1`  | string | PUK1. Default: generated. |
| `pin2`  | string | PIN2. Default: generated. |
| `puk2`  | string | PUK2. Default: generated. |
| `adm1`  | string | ADM1. Default: generated. |

| Field                                                           | Required |
| --------------------------------------------------------------- | -------- |
| `iccid`, `imsi`, `mnc_length`, `profile_type`, `ki`, `opc`      | Yes      |
| `msisdn`                                                        | When the profile type has `isim` |
| Other fields                                                    | No       |

Responses never return `ki` or `opc`.

## Profile Codes

Profile codes are the PIN, PUK and ADM codes of a profile.

| Field  | Type   | Description |
| ------ | ------ | ----------- |
| `pin1` | string | PIN1. |
| `puk1` | string | PUK1. |
| `pin2` | string | PIN2. |
| `puk2` | string | PUK2. |
| `adm1` | string | ADM1. |

## Download Order

A download order lets one eUICC download a profile.

| Field                        | Type    | Description |
| ---------------------------- | ------- | ----------- |
| `iccid`                      | string  | ICCID of the profile. |
| `eid`                        | string  | EID of the only eUICC that may download the profile. |
| `confirmation_code_required` | boolean | The download needs the confirmation code. |
| `state`                      | string  | [State](#profile-state) of the profile. |
| `download_attempts`          | int     | Download attempts since the order was created. |
| `created_at`                 | string  | Creation time. |

### Activation Code

An activation code is the code an end user gives the LPA to download the profile of a download order.

| Field             | Type   | Description |
| ----------------- | ------ | ----------- |
| `matching_id`     | string | MatchingID. |
| `activation_code` | string | Activation code, `LPA:1$<SM-DP+ address>$<MatchingID>`, with `$$1` when a confirmation code is required. |

## Create a Download Order

This path releases a profile for download, and returns the download order with its activation code.

### Request Body

| Field               | Type   | Required | Description |
| ------------------- | ------ | -------- | ----------- |
| `eid`               | string | No       | EID of the only eUICC that may download the profile. |
| `confirmation_code` | string | No       | Confirmation code the end user enters to download the profile. |

## Cancel a Download Order

This path cancels the download order of a profile.

### Query Parameters

| Parameter     | Description |
| ------------- | ----------- |
| `final_state` | State of the profile after the cancellation: `available` or `unavailable`. Default `available`. |
