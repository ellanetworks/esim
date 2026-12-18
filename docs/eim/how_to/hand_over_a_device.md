---
description: Step-by-step instructions to hand over a device managed by Ella eIM to another eIM.
---

# Hand Over a Device to Another eIM

This guide moves a device from this Ella eIM to another eIM: it adds the new eIM to the eUICC, then removes this one.

## 1. Register the eUICC at the new eIM

On the new Ella eIM:

1. Go to **eUICCs** and select **Register**.
2. Enter the **EID**, and keep **Counter value** at `0`.
3. Select **Register**.

## 2. Get the identity of the new eIM

On the new Ella eIM, go to **eIM Identity** and copy the **eIM ID**, **eIM ID type** and **FQDN** from the **eIM** card, and the public key from the **Signing public key** card.

## 3. Add the new eIM

1. On this Ella eIM, go to **eUICCs** and open the eUICC.
2. Select **Manage eIMs**.
3. Set **Operation** to **Add eIM**.
4. Enter the **eIM ID**, **eIM ID type** and **eIM public key** of the new eIM. With an **eIM ID type** other than FQDN, also enter the **eIM FQDN**.
5. Set **Counter value** to `0`.
6. Under **Supported protocols**, check **Retrieval over HTTPS**.
7. Select **Queue**.
8. Wait for the device's next poll. In **Packages**, open the package. Its **State** is **Done**, and the `addEim` command of its result is **OK**.

## 4. Remove this eIM

1. Select **Manage eIMs**.
2. Set **Operation** to **Delete eIM**.
3. Enter the **eIM ID** of this Ella eIM, from the **eIM Identity** page.
4. Select **Queue**.
5. Wait for the device's next poll. In **Packages**, open the package. Its **State** is **Done**, and the `deleteEim` command of its result is **OK**.

## 5. Delete the eUICC

On the page of the eUICC, select **Delete**, then **Delete**.
