---
description: Step-by-step instructions to hand over a device managed by Ella eIM to another eIM.
---

# Hand Over a Device to Another eIM

This guide moves a device from this Ella eIM to another eIM: it adds the new eIM to the eUICC, then removes this one.

## Prerequisites

- The device is [onboarded](onboard_a_device.md) on this Ella eIM.
- From the new eIM: its eIM ID, eIM ID type, FQDN, and public key in PEM. On Ella eIM, they are on the **eIM Identity** page.
- A user with the Admin role.

## 1. Register the eUICC at the new eIM

Register the EID at the new eIM, with the counter value `0`. On Ella eIM, see [Onboard a Device](onboard_a_device.md#3-register-the-euicc).

## 2. Add the new eIM

1. In the UI, go to **eUICCs** and open the eUICC.
2. Select **Queue eCO**.
3. Set **Operation** to **Add eIM**.
4. Enter the **eIM ID**, **eIM ID type** and **eIM public key** of the new eIM. With an **eIM ID type** other than FQDN, also enter the **eIM FQDN**.
5. Set **Counter value** to `0`.
6. Under **Supported protocols**, check **Retrieval over HTTPS**.
7. Select **Queue**.
8. Wait for the device's next poll. In **History**, open the package. Its **State** is **Done**, and the `addEim` command of its result is **OK**.

## 3. Remove this eIM

1. Select **Queue eCO**.
2. Set **Operation** to **Delete eIM**.
3. Enter the **eIM ID** of this Ella eIM, from the **eIM Identity** page.
4. Select **Queue**.
5. Wait for the device's next poll. In **History**, open the package. Its **State** is **Done**, and the `deleteEim` command of its result is **OK**.

## 4. Delete the eUICC

On the page of the eUICC, select **Delete**, then **Delete**.
