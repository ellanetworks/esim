---
description: How Ella eIM fits in IoT Remote SIM Provisioning, how it manages profiles and downloads, and how it is built.
---

# Architecture

## IoT Remote SIM Provisioning

Ella eIM manages the eSIM profiles of IoT devices remotely. It is the eIM of GSMA SGP.32: it decides which profiles each device downloads, enables, disables and deletes, and checks that the device did it.

Three parties take part:

- **The IPA**, on the device, relays messages between the eUICC and the eIM. It polls the eIM for work.
- **Ella eIM** decides what each eUICC does, signs those orders, and checks the results.
- **The SM-DP+** prepares profiles and delivers them, as for phones. It can be [Ella SM-DP+](../../explanation/architecture.md) or any other.

Operators use the UI or the API of Ella eIM.

<figure markdown="span">
  ![IoT Remote SIM Provisioning](../../images/eim_arch.svg){ width="700" }
  <figcaption>IoT Remote SIM Provisioning</figcaption>
</figure>

## In the network

Ella eIM runs inside the site: a factory, a utility, a private network. Only two flows cross its boundary:

- **ESipa**, from the devices to Ella eIM. Devices start every exchange, so they need no open inbound port.
- **ES9+**, from Ella eIM to the SM-DP+. Only for indirect downloads and notifications.

The SM-DP+ never reaches the devices, and the devices never reach the SM-DP+ in indirect download. A site can keep its devices on a closed network, with Ella eIM as their only way out.

## eUICC Packages

Ella eIM changes an eUICC through signed eUICC Packages: enable, disable or delete a profile, list profiles, or change the eIMs the eUICC trusts. The eUICC runs a package only if Ella eIM's key signed it.

Each package carries a counter, one higher than the last one for that eUICC. The eUICC refuses a counter it has already seen, so a captured package can't be replayed. An eUICC can also hold an association token, which ties packages to one association of the eIM with the eUICC.

The IPA fetches the next package at each poll. A package waits in the queue until then, so changes take effect at the device's pace, not at once.

## Profile download

The eIM triggers a download with an activation code. Who talks to the SM-DP+ depends on the device:

- **Direct download.** The IPA connects to the SM-DP+ itself, as a phone's LPA does. The device needs a route to the SM-DP+.
- **Indirect download.** Ella eIM relays the download between the IPA and the SM-DP+. The device only needs a route to Ella eIM. The IPA must support it. The eIM Configuration Data that Ella eIM exports always allows it.

Either way, the profile is encrypted for the eUICC only. Ella eIM can't read it.

## Profile switching and rollback

Enabling a profile can cut a device off: if the new profile has no coverage, the device can't reach Ella eIM to switch back. With the rollback flag on an enable, the IPA may return to the previous profile when the new one fails to provide connectivity.

## A single binary

Ella eIM is one binary that embeds its web UI, its HTTP API and its SQLite database.
