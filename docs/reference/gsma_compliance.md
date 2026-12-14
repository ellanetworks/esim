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

The version in the `X-Admin-Protocol` header of each ES9+ request selects the behaviour of the response.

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
- **AuthenticateClient.** Activation code with a MatchingID, Default SM-DP+ with a download order bound to an EID and an empty or omitted MatchingID, and confirmation codes.
- **GetBoundProfilePackage.** Profile protection with the session keys S-ENC and S-MAC. A retry after a failed attempt reuses the previous otPK.eUICC.ECKA, and the bound profile package is rebound to the new transaction.
- **HandleNotification.** Profile installation results, and signed install, enable, disable, and delete notifications.
- **CancelSession.** All reasons. End user postponed and timeout keep the download order.

### ES8+ (SGP.22 §5.5)

The functions of the bound profile package, which the eUICC runs.

- **InitialiseSecureChannel.**
- **ConfigureISDP.**
- **StoreMetadata.** ICCID, service provider name, profile name, and notification addresses for enable, disable, and delete.
- **LoadProfileElements.**

### Download orders (SGP.22 §3.1.6)

The life of a profile download order at the SM-DP+.

- **MatchingID.** Unique, from `0`–`9`, `A`–`Z`, and `-` (§4.1.1).
- **Expiry.** A download order past its expiry is refused with `8.8.5` `4.10`. The ASN.1 binding code depends on the protocol version.
- **Installation errors.** A profile installation result with an error moves the profile to `error`, for every ErrorReason, including `31` and `32`.
- **Retry limits.** See [ES9+](es9plus.md#limits).
- **Field-Test eUICCs.** Downloads to eUICCs with ppVersion `255.255.255` are refused with `8.2.5` `4.3` for profile types with `refuse_field_test_euiccs`. See [Profile Types](api/profile_types.md).

### Certificates and TLS (SGP.22 §2.6, §2.7, §4.5.2)

The certificates and TLS settings of the SM-DP+.

| Item | Value |
| ---- | ----- |
| Certificate chains | Variant O |
| Curve | NIST P-256 |
| TLS versions | 1.2 and 1.3 |
| TLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` |
| TLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| TLS groups | `secp256r1` |
| Revocation | CRLs of each CI, downloaded from the distribution points or read from files |

### Test options (SGP.23 v1.16 §2.1.4)

The SM-DP+ options declared for the SGP.23 v1.16 test cases.

| Option | Description |
| ------ | ----------- |
| `O_P_SESSION_KEYS` | Profile protection with the session keys S-ENC and S-MAC |
| `O_P_REUSE_OTPK` | Reuse of otPK.eUICC.ECKA from a previous unsuccessful download attempt |

## Not supported

Features of the SM-DP+ role of SGP.22 v2.5 and v2.7 that Ella eSIM does not implement.

- **ES2+.** Operators order profiles through the [API](api/profiles.md).
- **ES12 and SM-DS.** Events are not registered on an SM-DS.
- **Activation Code Retrieval.** An AuthenticateClient request with `useMatchingIdForAcr` is processed as a profile download, and an `ACR-` MatchingID is refused with `8.2.6` `3.8`.
- **Protected profile packages.** PPK-ENC and PPK-MAC, and the ReplaceSessionKeys function of ES8+.
- **brainpoolP256r1 and FRP256V1.** For certificates, signatures, key agreement, and TLS.
- **Profile metadata.** Icons, profile owner, profile policy rules, and the test and provisioning profile classes. The notification configuration is fixed.
- **Downloads to eUICCs with SGP.22 v3 certificate chains.**
- **Test options `O_P_ES2+_RETRY` and `O_P_TLS_BRP`.**
