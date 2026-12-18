---
description: RESTful API reference for viewing the identity of Ella eIM and exporting its eIM Configuration Data.
---

# eIM Identity

The eIM identity is how eUICCs know Ella eIM.

## Get the eIM Identity

This path returns the eIM identity.

| Method | Path          |
| ------ | ------------- |
| GET    | `/api/v1/eim` |

### Response Fields

| Field           | Type   | Description |
| --------------- | ------ | ----------- |
| `eim_id`        | string | The eIM ID. |
| `eim_id_type`   | string | `oid`, `fqdn` or `proprietary`. |
| `fqdn`          | string | The FQDN the IPA reaches the eIM at. |
| `esipa_address` | string | The address the ESipa server listens on. |
| `public_key`    | string | The public key of the eIM signing key, in PEM. |

### Sample Response

```json
{
    "result": {
        "eim_id": "eim.example.com",
        "eim_id_type": "fqdn",
        "fqdn": "eim.example.com",
        "esipa_address": "0.0.0.0:5051",
        "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
}
```

## Export the eIM Configuration Data

This path returns the eIM Configuration Data to load on an eUICC.

| Method | Path                             |
| ------ | -------------------------------- |
| POST   | `/api/v1/eim/configuration-data` |

### Parameters

- `counter_value` (int, optional): The initial `counterValue` of the eIM on the eUICC. Default `0`.
- `association_token` (boolean, optional): Asks the eUICC to generate an association token. Default `false`.
- `trusted_tls_certificate` (string, optional): The PEM certificate the IPA trusts for the ESipa TLS server. Default: none.
- `euicc_ci_pkid` (string, optional): The SubjectKeyIdentifier of the CI the eUICC uses for this eIM, in hexadecimal.
- `add_initial_eim_request` (boolean, optional): Wraps the configuration in an `AddInitialEimRequest`. Default `false`.

### Sample Request

```json
{
    "counter_value": 0,
    "add_initial_eim_request": true
}
```

### Response Fields

| Field | Type   | Description |
| ----- | ------ | ----------- |
| `der` | string | The DER, in base64. |
| `hex` | string | The same DER, in upper-case hex. |

### Sample Response

```json
{
    "result": {
        "der": "...",
        "hex": "..."
    }
}
```
