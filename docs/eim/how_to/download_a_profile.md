---
description: Step-by-step instructions to download a profile to a device through Ella eIM.
---

# Download a Profile

This guide downloads a profile to a device managed by Ella eIM.

## Prerequisites

- An [onboarded device](onboard_a_device.md).

## 1. Create a download order

1. In Ella SM-DP+, go to **Profiles** and open the profile.
2. In the **Download Order** card, select **Create**.
3. Enter the **EID** of the eUICC, then select **Create**.
4. Copy the **Activation code**.

## 2. Download the profile

1. In Ella eIM, go to **eUICCs** and open the eUICC.
2. Select **Download a Profile**.
3. Select **Activation code** and enter the activation code.
4. Select **Queue**.
5. Wait for the device's next poll. In **Packages**, open the package. Its **State** is **Done**, and its result has the **Outcome** `installed` and the **ICCID** of the profile.

## 3. Enable the profile

1. In **Profiles**, select **Enable** on the row of the profile, then **Queue**.
2. Wait for the device's next poll. The **State** of the profile is **Enabled**.
