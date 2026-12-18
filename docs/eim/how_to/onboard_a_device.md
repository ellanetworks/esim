---
description: Step-by-step instructions to load the eIM Configuration Data of Ella eIM on a device and register its eUICC.
---

# Onboard a Device

This guide makes Ella eIM the eIM of a device: it loads the eIM Configuration Data on the eUICC and registers the eUICC in Ella eIM.

## Prerequisites

- Ella eIM installed.
- The EID of the eUICC.
- A user with the Network Manager or Admin role.

## 1. Export the eIM Configuration Data

1. In the UI, go to **eIM Identity** and select **Export configuration data**.
2. Set **Trusted TLS certificate** to the issuer of the ESipa TLS certificate, if the IPA does not trust it.
3. Select **Export**. The UI downloads `eim-configuration-data.hex`.

## 2. Load the eIM Configuration Data on the eUICC

=== "At manufacture"

    Give `eim-configuration-data.hex` to the eUICC manufacturer, to load on the eUICC.

=== "Through the IPA"

    1. In the UI, go to **eIM Identity** and select **Export configuration data**.
    2. Check **Wrap the configuration in an AddInitialEimRequest**, then select **Export**. The UI downloads `add-initial-eim-request.hex`.
    3. Send `add-initial-eim-request.hex` to the eUICC with the ES10b AddInitialEim function of the IPA.

## 3. Register the eUICC

1. In the UI, go to **eUICCs** and select **Register**.
2. Enter the **EID**.
3. Set **Counter value** to the **Counter value** of step 1, if you changed it.
4. Enter the **eUICC certificate** and the **EUM certificate**, if you have them.
5. Select **Register**.

## 4. Verify

Start the IPA of the device. After its first poll, the **Last seen** column of the eUICC in **eUICCs** shows the time of the poll.
