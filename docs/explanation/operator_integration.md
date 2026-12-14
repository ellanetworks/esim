---
description: How operator systems order profiles from Ella eSIM over ES2+.
---

# Operator Integration

Operator systems order profiles from Ella eSIM over ES2+. The device then downloads the profile from Ella eSIM, and Ella eSIM reports the progress to the operator system.

<figure markdown="span">
  ![Download with ES2+](../images/es2p_download.svg){ width="800" }
  <figcaption>Download with ES2+</figcaption>
</figure>

## Ordering a profile

The operator system drives each order with four calls:

1. **DownloadOrder** reserves a profile.
2. **ConfirmOrder** sets the MatchingID and the confirmation code.
3. **ReleaseProfile** makes the profile downloadable.
4. **CancelOrder** ends the order.

Each operator system sees only its own orders.

## Finding the order

A device finds its order in one of three ways:

- **Activation code:** the user scans the code that the operator system gave them.
- **Default SM-DP+:** the device knows Ella eSIM's address and asks with its EID. The order has an EID and no MatchingID.
- **SM-DS:** the device asks the SM-DS, which points it to Ella eSIM. Ella eSIM registers the order on the SM-DS at release, and removes it when the order ends.

## Progress

Ella eSIM tells the operator system how each download goes.

## Resent calls

An operator system may send the same call twice, for example after a timeout. Ella eSIM answers a resent call with the first answer, and changes nothing.
