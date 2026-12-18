---
description: Set up a device so that you can manage its eSIM profiles from Ella eIM.
---

# Onboard a Device

This guide sets up a device so that you can manage its eSIM profiles from Ella eIM.

## Prerequisites

- The EID of the eUICC.

## 1. Load the eIM Configuration Data on the eUICC

1. In the UI, go to **eIM Identity** and select **Export configuration data**.
2. Set **Trusted TLS certificate** to the issuer of the ESipa TLS certificate, if the IPA does not trust it.
3. Load the configuration on the eUICC:

    === "At manufacture"

        1. Select **Export**. The UI downloads `eim-configuration-data.hex`.
        2. Give `eim-configuration-data.hex` to the eUICC manufacturer, to load on the eUICC.

    === "Through the IPA"

        1. Check **Wrap the configuration in an AddInitialEimRequest**, then select **Export**. The UI downloads `add-initial-eim-request.hex`.
        2. Send `add-initial-eim-request.hex` to the eUICC with the ES10b AddInitialEim function of the IPA.

## 2. Register the eUICC

1. In the UI, go to **eUICCs** and select **Register**.
2. Enter the **EID**.
3. Select **Register**.

## 3. Verify

Start the IPA of the device. After its first poll, the **Last seen** column of the eUICC in **eUICCs** shows the time of the poll.
