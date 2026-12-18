---
description: Paths, status codes, notifications and limits of the ES2+ interface of Ella SM-DP+.
---

# ES2+

The paths, status codes, notifications and limits of the ES2+ interface, which operators use to order profiles.

## Paths

Ella SM-DP+ serves these paths on the [`es2plus` listener](config_file.md).

| Function | Method | Path |
| -------- | ------ | ---- |
| DownloadOrder | POST | `/gsma/rsp2/es2plus/downloadOrder` |
| ConfirmOrder | POST | `/gsma/rsp2/es2plus/confirmOrder` |
| CancelOrder | POST | `/gsma/rsp2/es2plus/cancelOrder` |
| ReleaseProfile | POST | `/gsma/rsp2/es2plus/releaseProfile` |

Ella SM-DP+ calls this path on the `notification_url` of the [ES2+ client](api/es2plus_clients.md).

| Function | Method | Path |
| -------- | ------ | ---- |
| HandleDownloadProgressInfo | POST | `<notification_url>/gsma/rsp2/es2plus/handleDownloadProgressInfo` |

## Client authentication

| Item | Value |
| ---- | ----- |
| TLS client certificate | Required, issued by the `trust_anchor` of exactly one ES2+ client. |
| `functionRequesterIdentifier` | The `function_requester_identifier` of the ES2+ client that owns the certificate. |
| `functionCallIdentifier` | Required. A DownloadOrder by `profileType` resent with the same value gets the same profile. |
| Orders | Each ES2+ client acts only on the orders it created with DownloadOrder. |
| `X-Admin-Protocol` of responses | `gsma/rsp/v2.7.0` |
| Audit log actor | `es2plus:<name>` |

## Status codes

The status codes of failed functions.

| Function | Case | Status code |
| -------- | ---- | ----------- |
| All | Unknown `functionRequesterIdentifier`, or a certificate of another ES2+ client | `1.1` `1.1` |
| All | Missing `X-Admin-Protocol` | `1.3.2` `2.2` |
| All | Unsupported `X-Admin-Protocol` | `1.3.2` `3.1` |
| All | Invalid JSON | `1.3.1` `2.1` |
| All | Internal error | `1.2` `4.2` |
| All | Encryption keys locked | `1.2` `4.4` |
| All | Missing `header`, `functionRequesterIdentifier`, `functionCallIdentifier` or mandatory field | `1.6` `2.2` |
| All | Invalid field | `1.6` `2.1` |
| All | Unknown ICCID | `8.2.1` `3.9` |
| All but DownloadOrder | Order of another ES2+ client, or created in Ella | `8.2.1` `1.2` |
| DownloadOrder | Neither `iccid` nor `profileType` | `1.6` `2.3` |
| DownloadOrder | Unknown profile type | `8.2.5` `3.9` |
| DownloadOrder | No available profile of the profile type | `8.2.5` `3.7` |
| DownloadOrder | `iccid` of another profile type | `8.2.5` `3.8` |
| DownloadOrder | Profile not available, or allocated to another ES2+ client | `8.2.1` `3.3` |
| ConfirmOrder | Profile without a download order | `8.2.1` `3.5` |
| ConfirmOrder | Empty MatchingID or SM-DS without an EID | `8.1.1` `2.2` |
| ConfirmOrder | EID other than the EID of the order | `8.1.1` `3.10` |
| ConfirmOrder | MatchingID in use or used before, or other than the MatchingID of a resent call | `8.2.6` `3.3` |
| ConfirmOrder | Confirmation code or SM-DS other than those of a resent call | `8.2.1` `3.3` |
| ConfirmOrder | SM-DS with an empty MatchingID | `8.2.6` `2.1` |
| ConfirmOrder | Invalid `smdsAddress`, or SM-DS not reachable | `8.9` `5.1` |
| ConfirmOrder | SM-DS refuses the event | `8.9` `4.2` |
| CancelOrder | Missing EID of an order bound to an EID | `1.6` `2.3` |
| CancelOrder | EID other than the EID of the order | `8.2.1` `3.10` |
| CancelOrder | MatchingID other than the MatchingID of the order | `8.2.6` `3.10` |
| CancelOrder | Profile `downloaded` or `installed`, or `error` after a download | `8.2.1` `3.3` |
| CancelOrder | Profile `available` or `unavailable` | `8.2.1` `3.5` |
| ReleaseProfile | Profile not `confirmed` | `8.2.1` `3.5` |

## Download progress notifications

| Point | Sent when | `notificationPointStatus` |
| ----- | --------- | ------------------------- |
| `1` | The download attempt limit is reached. | `Failed`, `8.8.5` `6.4` |
| `1` | The eligibility check fails. | `Failed`, status code of the check |
| `1` | CancelSession ends the order before GetBoundProfilePackage. | `Failed`, status code of the cancel reason |
| `2` | The confirmation code attempt limit is reached. | `Failed`, `8.2.7` `6.4` |
| `3` | GetBoundProfilePackage succeeds. | `Executed-Success` |
| `3` | CancelSession ends the order after GetBoundProfilePackage. | `Failed`, status code of the cancel reason |
| `4` | The eUICC reports the installation result. | `Executed-Success` or `Failed`, with `resultData` |

| Item | Value |
| ---- | ----- |
| Recipient | The ES2+ client that created the order, if it has a `notification_url`. |
| Order | One profile's notifications in the order they occur. |
| `functionCallIdentifier` | The same on every attempt of a notification. |
| Delivered | HTTP `204` |
| Redirects | Not followed. |
| Retries | After 10 seconds, doubling up to 1 hour. |
| Given up | 24 hours after the notification occurred. Audited as `es2plus_notification_failed`. |

## SM-DS event deletion

| Item | Value |
| ---- | ----- |
| Sent when | CancelOrder, a cancelled order in Ella, the end of the download, or the order going to `error`. |
| Retries | After 10 seconds, doubling up to 1 hour. |
| Given up | 24 hours after the deletion was queued. Audited as `smds_delete_event_failed`. |

## Limits

| Limit | Value | Response |
| ----- | ----- | -------- |
| Request body | 64 KiB | `400` |
| Content type | `application/json` | `415` |
| ES12 request timeout | 10 seconds | `8.9` `5.1` |
| Notification connection and TLS handshake timeout | 5 seconds | Retried |
| Notification request timeout | 30 seconds | Retried |
