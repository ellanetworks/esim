---
description: How Ella eSIM fits in Remote SIM Provisioning, how a profile download works, and how it is built.
---

# Architecture

## Remote SIM Provisioning

Ella eSIM is an SM-DP+, the server that prepares eSIM profiles, binds each to one eUICC, and delivers it over the internet. The phone's Local Profile Assistant (LPA) talks to Ella eSIM, and relays the messages between Ella eSIM and the eSIM chip (eUICC). Operators order profiles through Ella eSIM's UI or API.

<figure markdown="span">
  ![Remote SIM Provisioning](../images/esim_arch.svg){ width="700" }
  <figcaption>Remote SIM Provisioning</figcaption>
</figure>

## Profile download

A profile download moves a subscriber's eSIM profile from Ella eSIM to the eUICC. The steps follow SGP.22.

### Order

The operator creates a download order for a profile in Ella eSIM. The profile becomes `released`.

The operator gives the end user an activation code, often as a QR code. It tells the phone where Ella eSIM is, and which order to download.

### Authentication

The eUICC and Ella eSIM prove their identity to each other. Each signs a random challenge from the other, and sends its certificate. The eUICC checks that Ella eSIM's certificate comes from a certificate issuer (CI) it trusts. Ella eSIM checks that the eUICC's certificate comes from its manufacturer (EUM), and the manufacturer's from a CI that Ella eSIM trusts. See [Security](security.md).

### Eligibility

Ella eSIM finds the order, and checks that this eUICC may download it. The LPA shows the profile to the end user for consent, and asks for the confirmation code when the order has one.

### Binding

Ella eSIM encrypts the profile with keys that only this eUICC can derive, for this download only, and signs it. The result is the bound profile package. The profile becomes `downloaded`.

With an [HSM](../how_to/use_an_hsm.md), the signing key and the key that agrees the encryption keys with the eUICC stay on the HSM. The encryption keys stay on the HSM too when it supports it. Otherwise they are in memory for the duration of the binding.

### Installation

The eUICC installs the profile, then sends a signed installation result. The profile becomes `installed`, or `error` when the installation failed.

The LPA also sends notifications when the end user enables, disables or deletes the profile. Ella eSIM records them.

## eSIM in private networks

Private network operators need to configure their subscribers with specific PLMNs, IMSIs and other parameters.

However, a phone's eSIM chip only accepts profiles from servers that the GSMA has approved. This is set at the factory and can't be changed. This forces a choice on the private network operator:

- **Physical SIM cards** instead of eSIM. This requires purchasing and distributing physical SIM cards.
- **A GSMA-approved SM-DP+** that delivers the profiles. GSMA has an expensive and opaque audit process to approve eSIM operators.
- **A private SM-DP+** that delivers the profiles. This requires eUICCs that trust the private SM-DP+'s certificate issuer, such as test eUICCs or eUICCs built for the operator.

Ella eSIM can serve as either: a private SM-DP+, or a GSMA-approved one once the GSMA has audited the operator that runs it and issued its certificates.

## A single binary

Ella eSIM is one binary that embeds its web UI, its HTTP API and its SQLite database.
