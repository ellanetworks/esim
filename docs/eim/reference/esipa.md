---
description: Functions, bindings, TLS settings and limits of the ESipa interface of Ella eIM.
---

# ESipa

The functions, bindings, TLS settings and limits of the ESipa interface, which IPAs use to fetch eIM Packages and to download profiles through Ella eIM.

## Functions

| Function | Description |
| -------- | ----------- |
| GetEimPackage | Returns the next package of the eUICC, or `noEimPackageAvailable`. |
| ProvideEimPackageResult | Stores the result of a package, queues its notifications for their SM-DP+, and acknowledges them. |
| HandleNotification | Stores a result, or queues a notification for its SM-DP+, and answers `204`. |
| InitiateAuthentication | Indirect download: relayed to the SM-DP+. |
| AuthenticateClient | Indirect download: relayed to the SM-DP+. |
| GetBoundProfilePackage | Indirect download: relayed to the SM-DP+. |
| CancelSession | Indirect download: relayed to the SM-DP+. |
| TransferEimPackage | Not supported: `501`. |

## Bindings

Both bindings take `POST` requests.

| Binding | Path | Content type |
| ------- | ---- | ------------ |
| ASN.1   | `/gsma/rsp2/asn1` | `application/x-gsma-rsp-asn1` |
| JSON    | `/gsma/rsp2/esipa/<function>`, such as `/gsma/rsp2/esipa/getEimPackage` | `application/json` |

| Request | Response |
| ------- | -------- |
| `X-Admin-Protocol` other than `gsma/rsp/v<x>.<y>.<z>` | `400` |
| Another content type | `415` |
| A body over 1 MiB | `400` |
| An unknown JSON function | `404` |

Responses carry `X-Admin-Protocol: gsma/rsp/v1.3.0`.

## EID errors

The errors of GetEimPackage and ProvideEimPackageResult about the EID.

| Case | ASN.1 | JSON subject and reason |
| ---- | ----- | ----------------------- |
| No package | `noEimPackageAvailable(1)` | `8.1.1` `3.7` |
| EID not registered | `eidNotFound(2)` | `8.1.1` `3.9` |
| Invalid EID | `invalidEid(3)` | `8.1.1` `2.1` |
| Missing EID | `missingEid(4)` | `8.1.1` `2.2` |

## TLS

| Item | Value |
| ---- | ----- |
| Certificate | CERT.EIM.TLS, from `esipa.tls` in the [configuration file](config_file.md), with a NIST P-256 key. Ella eIM refuses to start with any other. |
| TLS versions | 1.2 and 1.3. 1.2 only with `esipa.disable_tls13`. |
| TLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` |
| TLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| TLS groups | `secp256r1` |

## Limits

| Limit | Value |
| ----- | ----- |
| Request body | 1 MiB |
| Request headers | 10 seconds |
| Request | 1 minute |
| Response | 1 minute |
| Idle connection | 120 seconds |
| eUICC Package | 64 KiB, or less when the eUICC says so |
| Indirect download session | 30 minutes from InitiateAuthentication |

## ES9+ to the SM-DP+

Ella eIM calls the SM-DP+ over ES9+ for indirect downloads and to forward notifications.

| Item | Value |
| ---- | ----- |
| Binding | JSON |
| TLS versions | 1.2 and 1.3, with a new connection for each call |
| TLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` |
| SM-DP+ TLS certificate | Issued under a CI of `trust.ci_certificates`, not revoked, for the SM-DP+ host name |
| Timeout | 30 seconds |
| Notification retries | Every 30 seconds, doubled after each attempt up to 1 hour. Failed after 10 attempts. |

Notifications go to each SM-DP+ in order, per eUICC: the next one waits for the previous one.
