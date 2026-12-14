---
description: Paths, status codes, notifications and limits of the ES2+ interface of Ella eSIM.
---

# ES2+

The ES2+ interface, which operators use to order profiles.

## Paths

Ella eSIM serves these paths on the [`es2plus` listener](config_file.md).

| Function | Method | Path |
| -------- | ------ | ---- |
| DownloadOrder | POST | `/gsma/rsp2/es2plus/downloadOrder` |
| ConfirmOrder | POST | `/gsma/rsp2/es2plus/confirmOrder` |
| CancelOrder | POST | `/gsma/rsp2/es2plus/cancelOrder` |
| ReleaseProfile | POST | `/gsma/rsp2/es2plus/releaseProfile` |

Ella eSIM calls this path on the `notification_url` of the [ES2+ client](api/es2plus_clients.md).

| Function | Method | Path |
| -------- | ------ | ---- |
| HandleDownloadProgressInfo | POST | `<notification_url>/gsma/rsp2/es2plus/handleDownloadProgressInfo` |

## Client authentication

| Item | Value |
| ---- | ----- |
| TLS client certificate | Required, issued by the `trust_anchor` of an ES2+ client. |
| `functionRequesterIdentifier` | The `function_requester_identifier` of the ES2+ client that owns the certificate. |
| `functionCallIdentifier` | Required. |
| Audit log actor | `es2plus:<name>` |

## Status codes

The status codes of the function-specific failures.

| Function | Case | Status code |
| -------- | ---- | ----------- |
| All | Unknown `functionRequesterIdentifier`, or a certificate of another ES2+ client | `1.1` `1.1` |
| All | Encryption keys locked | `1.2` `4.4` |
| All | Missing `header`, `functionRequesterIdentifier`, `functionCallIdentifier` or mandatory field | `1.6` `2.2` |
| All | Invalid field | `1.6` `2.1` |
| All | Unknown ICCID | `8.2.1` `3.9` |
| DownloadOrder | Neither `iccid` nor `profileType` | `1.6` `2.3` |
| DownloadOrder | Unknown profile type | `8.2.5` `3.9` |
| DownloadOrder | No available profile of the profile type | `8.2.5` `3.7` |
| DownloadOrder | `iccid` of another profile type | `8.2.5` `3.8` |
| DownloadOrder | Profile not available | `8.2.1` `3.3` |
| ConfirmOrder | Profile without a download order | `8.2.1` `3.5` |
| ConfirmOrder | Empty MatchingID or SM-DS without an EID | `8.1.1` `2.2` |
| ConfirmOrder | EID other than the EID of the order | `8.1.1` `3.10` |
| ConfirmOrder | MatchingID in use, or other than the MatchingID of a resent call | `8.2.6` `3.3` |
| ConfirmOrder | Confirmation code or SM-DS other than those of a resent call | `8.2.1` `3.3` |
| ConfirmOrder | SM-DS with an empty MatchingID | `8.2.6` `2.1` |
| ConfirmOrder | SM-DS not reachable | `8.9` `5.1` |
| ConfirmOrder | SM-DS refuses the event | `8.9` `4.2` |
| CancelOrder | Missing EID of an order bound to an EID | `1.6` `2.3` |
| CancelOrder | EID other than the EID of the order | `8.2.1` `3.10` |
| CancelOrder | MatchingID other than the MatchingID of the order | `8.2.6` `3.10` |
| CancelOrder | Profile `downloaded` or `installed` | `8.2.1` `3.3` |
| CancelOrder | Profile `available` or `unavailable` | `8.2.1` `3.5` |
| ReleaseProfile | Profile not `confirmed` | `8.2.1` `3.5` |

## Download progress notifications

| Point | Sent when | `notificationPointStatus` |
| ----- | --------- | ------------------------- |
| `1` | The download attempt limit is reached. | `Failed`, `8.8.5` `6.4` |
| `1` | CancelSession ends the order before GetBoundProfilePackage. | `Failed`, status code of the cancel reason |
| `2` | The confirmation code attempt limit is reached. | `Failed`, `8.2.7` `6.4` |
| `3` | GetBoundProfilePackage succeeds. | `Executed-Success` |
| `3` | CancelSession ends the order after GetBoundProfilePackage. | `Failed`, status code of the cancel reason |
| `4` | The eUICC reports the installation result. | `Executed-Success` or `Failed`, with `resultData` |

| Item | Value |
| ---- | ----- |
| Recipient | The ES2+ client that confirmed the order, if it has a `notification_url`. |
| Order | One profile's notifications in the order they occur. |
| Delivered | HTTP `204` |
| Retries | After 10 seconds, doubling up to 1 hour. |
| Given up | 24 hours after the notification occurred. Audited as `es2plus_notification_failed`. |

## Limits

| Limit | Value | Response |
| ----- | ----- | -------- |
| Request body | 64 KiB | `400` |
| Content type | `application/json` | `415` |
| ES12 request timeout | 10 seconds | `8.9` `5.1` |
