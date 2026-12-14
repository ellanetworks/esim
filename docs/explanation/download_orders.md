---
description: How download orders come from the UI, the API and ES2+, and how they move a profile to the eUICC.
---

# Download Orders

A download order lets one eUICC download one profile. Orders come from two sources.

## Orders from the UI and the API

A user creates the order in one step. The profile goes straight to `released`. Ella eSIM generates the MatchingID and shows the activation code.

## Orders from ES2+

An operator system drives the order in steps, as SGP.22 describes:

1. **DownloadOrder** reserves a profile. The profile is `allocated`, or `linked` when the operator gives an EID.
2. **ConfirmOrder** sets the MatchingID, the confirmation code and the SM-DS. The profile is `confirmed`, or `released` at once.
3. **ReleaseProfile** makes a `confirmed` profile downloadable.
4. **CancelOrder** ends the order and returns the profile to `available` or `unavailable`.

The operator owns the activation code. Ella eSIM keeps only what it needs to check the download.

## Default SM-DP+ and SM-DS

An order with an EID and an empty MatchingID suits devices that know Ella eSIM as their default SM-DP+. The device asks with its EID only.

An order with an SM-DS address lets the device discover the order. Ella eSIM registers an event on the SM-DS on release. It deletes the event when the order ends.

## Progress for the operator

The operator learns how the download goes through progress notifications. Ella eSIM stores each one with the state change that raises it. A background sender delivers them in order, and retries for a day.

## Resent calls

Networks fail. An operator may send the same call twice. Ella eSIM answers a resent call with the first answer, and changes nothing.
