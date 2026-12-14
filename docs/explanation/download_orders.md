---
description: How download orders come from the UI, the API and ES2+.
---

# Download Orders

A download order lets one eUICC download one profile. Orders come from two sources.

## Orders from the UI and the API

A user creates the order in one step. The profile goes straight to `released`. Ella eSIM generates the MatchingID and shows the activation code.

## Orders from ES2+

An operator system drives the order in four calls:

1. **DownloadOrder** reserves a profile.
2. **ConfirmOrder** sets the MatchingID and the confirmation code.
3. **ReleaseProfile** makes the profile downloadable.
4. **CancelOrder** ends the order.

Each operator system sees only its own orders. The operator owns the activation code. Ella eSIM keeps only what it needs to check the download.

## Default SM-DP+ and SM-DS

An order with an EID and an empty MatchingID suits devices that know Ella eSIM as their default SM-DP+. The device asks with its EID only.

An order with an SM-DS address lets the device discover the order. Ella eSIM registers an event on the SM-DS on release. It deletes the event when the order ends. A MatchingID names one event only, so Ella eSIM never takes it twice.

## Progress for the operator

Ella eSIM tells the operator how each download goes. It sends the notifications in order. It retries for a day.

## Resent calls

Networks fail. An operator may send the same call twice. Ella eSIM answers a resent call with the first answer, and changes nothing.
