---
description: Step-by-step instructions to download a profile to a device through Ella eIM.
---

# Download a Profile

This guide downloads a profile to a device managed by Ella eIM.

## Prerequisites

- An [onboarded device](onboard_a_device.md).
- An activation code for the eUICC, from the SM-DP+, such as `LPA:1$smdp.example.com$04386-AGYFT-A74Y8-3F815`. On the Ella eSIM SM-DP+, open the profile and select **Create** in the **Download Order** card.
- A user with the Network Manager or Admin role.

## Download the profile

1. In the UI, go to **eUICCs** and open the eUICC.
2. Select **Download a Profile**.
3. Select **Activation code** and enter the activation code.
4. Select **Queue**.
5. Wait for the device's next poll. In **Downloads**, open the package. Its **State** is **Done**, and its result has the **Outcome** `installed` and the **ICCID** of the profile.

## Cancel a download

1. In the UI, go to **eUICCs** and open the eUICC.
2. In **Downloads**, select **Cancel** on the download, then **Cancel package**.
