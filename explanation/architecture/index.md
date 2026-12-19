# Architecture

## Remote SIM Provisioning

Ella SM-DP+ is the server that prepares eSIM profiles and delivers them to phones. The phone's Local Profile Assistant (LPA) relays messages between Ella SM-DP+ and the eSIM chip (eUICC). Operators order profiles through the UI, the API or ES2+.

[![Remote SIM Provisioning](<https://docs.ellanetworks.com/esim/images/esim_arch.svg>)](<https://docs.ellanetworks.com/esim/images/esim_arch.svg>)

Remote SIM Provisioning

## Profile download

A profile download moves a subscriber's eSIM profile from Ella SM-DP+ to the eUICC. The steps follow SGP.22.

### Order

The operator creates a download order for a profile in the UI or the API, or from its own systems over ES2+. See [Operator Integration](<https://docs.ellanetworks.com/esim/explanation/operator_integration/index.md>).

The operator gives the end user an activation code, often as a QR code. It tells the phone where to download the profile.

### Authentication

The eUICC and Ella SM-DP+ prove their identity to each other with certificates. Each side trusts certificates from a certificate issuer (CI). See [Security](<https://docs.ellanetworks.com/esim/explanation/security/index.md>).

### Eligibility

Ella SM-DP+ finds the order and checks that this eUICC may download it. The LPA asks the end user for consent.

### Binding

Ella SM-DP+ encrypts each profile once, when it is created. At binding, it adds the keys to decrypt it, readable by this eUICC only, and signs the package. The profile becomes `downloaded`.

With an [HSM](<https://docs.ellanetworks.com/esim/how_to/use_an_hsm/index.md>), the signing and key agreement keys stay on the HSM.

### Installation

The eUICC installs the profile and reports the result. The profile becomes `installed`.

The LPA also reports when the end user enables, disables or deletes the profile.

## eSIM in private networks

Private network operators need to configure their subscribers with specific PLMNs, IMSIs and other parameters.

However, a phone's eSIM chip only accepts profiles from servers that the GSMA has approved. This is set at the factory and can't be changed. This forces a choice on the private network operator:

- **Physical SIM cards** instead of eSIM. This requires purchasing and distributing physical SIM cards.
- **A GSMA-approved SM-DP+** that delivers the profiles. GSMA has an expensive and opaque audit process to approve eSIM operators.
- **A private SM-DP+** that delivers the profiles. This requires eUICCs that trust the private SM-DP+'s certificate issuer, such as test eUICCs or eUICCs built for the operator.

Ella SM-DP+ can serve as either: a private SM-DP+, or a GSMA-approved one once the GSMA has audited the operator that runs it and issued its certificates.

IoT devices have no user to start a download. They need an eIM as well, which tells them which profiles to download and enable. Ella eSIM's [eIM](<https://docs.ellanetworks.com/esim/eim/explanation/architecture/index.md>) does this, and needs no GSMA certificate.

## A single binary

Ella SM-DP+ is one binary that embeds its web UI, its HTTP API and its SQLite database.
