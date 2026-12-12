---
description: RESTful API reference for the profile types of Ella eSIM, the templates of the profiles it generates.
---

# Profile Types

## Paths

| Method | Path | Role | Description |
| ------ | ---- | ---- | ----------- |
| GET    | `/api/v1/profile-types` | Any | List profile types, in the order of their names. |
| POST   | `/api/v1/profile-types` | Admin, Network Manager | Create a profile type. |
| GET    | `/api/v1/profile-types/{name}` | Any | Get a profile type. |
| PUT    | `/api/v1/profile-types/{name}` | Admin, Network Manager | Replace the settings of a profile type. |
| DELETE | `/api/v1/profile-types/{name}` | Admin, Network Manager | Delete a profile type. |

List paths take the `page` (default `1`) and `per_page` (default `25`) query parameters, and return `items`, `page`, `per_page` and `total_count`.

## Profile Type

A profile type is the template of a generated profile, without subscriber secrets.

| Field                    | Type    | Description |
| ------------------------ | ------- | ----------- |
| `name`                   | string  | Name. Unique. Cannot change. |
| `isim`                   | boolean | The profile has an ISIM application. |
| `five_g`                 | boolean | The USIM has DF 5GS. |
| `suci_protection_scheme` | string  | `none`, `null`, `profile_a` or `profile_b`. |
| `spn`                    | string  | Service provider name. Empty for none. |
| `smsc_address`           | string  | SMS service centre address, an E.164 number without `+`. Empty for none. |
| `hplmnwact`              | array   | [PLMNs with access technologies](#plmn-with-access-technologies) of EF HPLMNwAcT. |
| `oplmnwact`              | array   | [PLMNs with access technologies](#plmn-with-access-technologies) of EF OPLMNwAcT. |
| `fplmn`                  | array   | [PLMNs](#plmn) of EF FPLMN. |
| `usim_services`          | array   | EF UST service numbers to set on top of the [services the settings set](#usim-services). |
| `isim_services`          | array   | EF IST service numbers. |
| `pin`                    | object  | [PIN policy](#pin-policy). |
| `created_at`             | string  | Creation time. Response only. |
| `updated_at`             | string  | Time of the last change. Response only. |

### PLMN

A PLMN is a public land mobile network.

| Field | Type   | Description |
| ----- | ------ | ----------- |
| `mcc` | string | Mobile country code. |
| `mnc` | string | Mobile network code. |

### PLMN with Access Technologies

A PLMN with access technologies is a PLMN entry of a PLMN selector file.

| Field                 | Type   | Description |
| --------------------- | ------ | ----------- |
| `mcc`                 | string | Mobile country code. |
| `mnc`                 | string | Mobile network code. |
| `access_technologies` | array  | Any of `utran`, `eutran`, `ngran`, `gsm`. |

### PIN Policy

A PIN policy is the initial state of the PINs and PUKs of a profile.

| Field          | Type    | Description |
| -------------- | ------- | ----------- |
| `pin1_enabled` | boolean | PIN1 verification is on at installation. |
| `pin_attempts` | int     | Attempts for PIN1 and PIN2. |
| `puk_attempts` | int     | Attempts for PUK1 and PUK2. |

## Create a Profile Type

This path creates a profile type.

### Request Body

The fields of the [profile type](#profile-type), without `created_at` and `updated_at`.

| Field                    | Required |
| ------------------------ | -------- |
| `name`                   | Yes      |
| `suci_protection_scheme` | Yes      |
| `pin`                    | Yes      |
| Other fields             | No. A missing boolean is `false`, a missing list is empty, a missing string is empty. |

## Update a Profile Type

This path replaces every setting of a profile type.

### Request Body

The fields of [create a profile type](#create-a-profile-type), without `name`.

## Generated Profile

A generated profile has this content, by setting of its profile type.

| Setting                          | Profile content |
| -------------------------------- | --------------- |
| Always                           | Profile header, MF, PUK codes, PIN codes, USIM, EF HPLMNwAcT, Milenage AKA parameters, MNO security domain, end. |
| `isim`                           | ISIM, with its own Milenage AKA parameters: the key, OPc and initial SQN array of the USIM. |
| `five_g`                         | DF 5GS with EF 5GS3GPPLOCI, EF 5GSN3GPPLOCI, EF 5GS3GPPNSC, EF 5GSN3GPPNSC and EF UAC_AIC. |
| `suci_protection_scheme` not `none` | EF SUCI_Calc_Info and EF Routing_Indicator in DF 5GS. |
| `hplmnwact` not empty            | EF HPLMNwAcT with the list. |
| `hplmnwact` empty                | EF HPLMNwAcT with the IMSI's PLMN and E-UTRAN, plus NG-RAN with `five_g`. |
| `oplmnwact` not empty            | EF OPLMNwAcT with the list. |
| `fplmn` not empty                | EF FPLMN with the list. |
| `spn` not empty                  | EF SPN with the name. |
| `smsc_address` not empty         | EF SMSP with the address as TS-Service Centre Address, international E.164. |
| Subscriber MSISDN                | EF MSISDN with the MSISDN, international E.164. |

### USIM Services

The settings set these EF UST services.

| Service | Name | Set when |
| ------- | ---- | -------- |
| 12  | Short Message Service Parameters | `smsc_address` is not empty. |
| 19  | Service Provider Name | `spn` is not empty. |
| 21  | MSISDN | The subscriber has an MSISDN. |
| 33  | Packet Switched Domain | Always. |
| 42  | Operator controlled PLMN selector with Access Technology | `oplmnwact` is not empty. |
| 43  | HPLMN selector with Access Technology | Always. |
| 85  | EPS Mobility Management Information | Always. |
| 122 | 5GS Mobility Management Information | `five_g`. |
| 124 | Subscription identifier privacy support | `suci_protection_scheme` is not `none`. |
| 126 | UAC Access Identities support | `five_g`. |
