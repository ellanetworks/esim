---
description: The GSMA specifications, interfaces, and test options Ella eSIM implements.
---

# GSMA Compliance

Ella eSIM implements the SM-DP+ of GSMA SGP.22 v2.5 and v2.7 consumer Remote SIM Provisioning.

!!! note

    Open an [issue](https://github.com/ellanetworks/esim/issues) if you notice a GSMA-compliance gap or require a new capability for a production deployment.

## Supported

The interfaces, functions, and test options of the SM-DP+ role.

### Protocol versions (SGP.22 §6.2)

The version in the `X-Admin-Protocol` header of each ES9+ request selects the behaviour of the response. ES2+ responses carry `gsma/rsp/v2.7.0`, the highest version supported.

| Request header | Response header | Behaviour |
| -------------- | --------------- | --------- |
| `gsma/rsp/v2.0.0` to `gsma/rsp/v2.5.x`, `gsma/rsp/v3.x.y` | `gsma/rsp/v2.5.0` | SGP.22 v2.5 |
| `gsma/rsp/v2.6.0` and later v2 versions | `gsma/rsp/v2.7.0` | SGP.22 v2.7 |

Error codes of the ASN.1 binding per behaviour:

| Case | SGP.22 v2.5 | SGP.22 v2.7 |
| ---- | ----------- | ----------- |
| Expired download order at AuthenticateClient | `undefinedError(127)` | `downloadOrderExpired(18)` |
| Expired download order at GetBoundProfilePackage | `downloadOrderExpired(6)` | `undefinedError(127)` |

### ES9+ (SGP.22 §5.6)

The functions LPAs call to download a profile, over HTTPS with the JSON binding (§6.5) and the ASN.1 binding (§6.6).

- **InitiateAuthentication.** For eUICCs of SGP.22 v2.x.
- **AuthenticateClient.** Activation codes, Default SM-DP+, and confirmation codes.
- **GetBoundProfilePackage.** Protected profile packages with PPK-ENC and PPK-MAC per profile.
- **HandleNotification.** Profile installation results, and install, enable, disable, and delete notifications.
- **CancelSession.** All reasons.

### ES2+ (SGP.22 §5.3)

The functions operators call to manage download orders, over HTTPS with mutual TLS and the JSON binding (§6.5). See [ES2+](es2plus.md).

- **DownloadOrder.** By ICCID or by profile type, with or without an EID.
- **ConfirmOrder.** With a MatchingID, a generated MatchingID, or an empty MatchingID; with or without a confirmation code and an SM-DS address.
- **CancelOrder.** Final status `Available` or `Unavailable`.
- **ReleaseProfile.**
- **HandleDownloadProgressInfo.** Notification points 1 to 4, sent to the ES2+ client that created the order.

### ES12 (SGP.22 §5.9)

The functions the SM-DP+ calls on an SM-DS, over HTTPS with mutual TLS and the JSON binding (§6.5). Ella eSIM checks the SM-DS certificate against the CRLs.

- **RegisterEvent.** When an order with an SM-DS address is released.
- **DeleteEvent.** When the order is cancelled, on a CancelSession that ends the order, on the profile installation result, and when the order goes to `Error`. Retried for 24 hours.

### ES8+ (SGP.22 §5.5)

The functions of the bound profile package, which the eUICC runs.

- **InitialiseSecureChannel.**
- **ConfigureISDP.**
- **StoreMetadata.** Set per [profile type](api/profile_types.md).
- **ReplaceSessionKeys.**
- **LoadProfileElements.**

### Downloads (SGP.22 §3.1.3)

The rules the SM-DP+ applies to profile downloads.

- **MatchingID.** Unique, from `0`–`9`, `A`–`Z`, and `-` (§4.1.1).
- **Expiry.** A download order past its expiry is refused with `8.8.5` `4.10`.
- **Installation errors.** An installation result with an error moves the profile to `error`.
- **Retry limits.** See [ES9+](es9plus.md#limits).
- **Field-Test eUICCs.** Refused with `8.2.5` `4.3` for profile types with `allow_field_test_euiccs` set to `false`.
- **Forbidden profile policy rules.** Refused with `8.2.5` `4.3`.

### Certificates and TLS (SGP.22 §2.6, §2.7, §4.5.2)

The certificates and TLS settings of the SM-DP+.

| Item | Value |
| ---- | ----- |
| Certificate chains | Variant O |
| Curve | NIST P-256 |
| TLS versions | 1.2 and 1.3 |
| TLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` |
| TLS 1.2 cipher suites as a client, to SM-DSs and operators | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` |
| TLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| TLS groups | `secp256r1` |
| Revocation | CRLs of each CI, downloaded from the distribution points or read from files |

### Test options (SGP.23 v1.16 §2.1.4)

The SM-DP+ options declared for the SGP.23 v1.16 test cases.

| Option | Description |
| ------ | ----------- |
| `O_P_REUSE_OTPK` | Reuse of otPK.eUICC.ECKA from a previous unsuccessful download attempt |
| `O_P_ES2+_RETRY` | Two identical ES2+ function calls in succession are accepted |

## Not supported

Mandatory features of the SM-DP+ role of SGP.22 v2.5 and v2.7 that Ella eSIM does not implement.

- **brainpoolP256r1.** For certificates, signatures, and key agreement.
