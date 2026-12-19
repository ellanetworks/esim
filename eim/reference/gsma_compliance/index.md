# GSMA Compliance

Ella eIM implements the eIM of GSMA SGP.32 v1.3 IoT Remote SIM Provisioning.

> [!NOTE]
>
> Open an [issue](<https://github.com/ellanetworks/esim/issues>) if you notice a GSMA-compliance gap or require a new capability for a production deployment.

## Supported

The interfaces and functions of the eIM role.

### Protocol versions (SGP.32 §6.1)

Ella eIM accepts ESipa requests with any `X-Admin-Protocol` of the form `gsma/rsp/v<x>.<y>.<z>`. ESipa responses carry `gsma/rsp/v1.3.0`.

### ESipa (SGP.32 §5.14)

The functions IPAs call, over HTTPS (§6.1), with the ASN.1 binding (§6.3) and the JSON binding (§6.4). See [ESipa](<https://docs.ellanetworks.com/esim/eim/reference/esipa/index.md>).

- **GetEimPackage.** eUICC Packages, IPA eUICC data requests and profile download triggers.
- **ProvideEimPackageResult.** eUICC Package results, IPA eUICC data and errors, with or without notifications.
- **HandleNotification.** Results and pending notifications.
- **InitiateAuthentication, AuthenticateClient, GetBoundProfilePackage, CancelSession.** For indirect profile download.

### ESep (SGP.32 §5.13)

The eUICC Packages that Ella eIM signs. See [Packages](<https://docs.ellanetworks.com/esim/eim/reference/api/packages/index.md>).

- **PSMOs.** Enable, with or without the rollback flag, Disable, Delete, ListProfileInfo, GetRAT, ConfigureImmediateEnable, SetFallbackAttribute, UnsetFallbackAttribute and SetDefaultDpAddress.
- **eCOs.** AddEim, with or without an association token, UpdateEim, DeleteEim and ListEim.
- **Replay protection.** A `counterValue` per eUICC, and the association token when the eUICC has one.
- **Result verification.** eUICC Package results are verified with the eUICC certificate, chained to a trusted CI through the EUM certificate.

### ES9+' (SGP.32 §5.7)

The functions Ella eIM calls on the SM-DP+, over HTTPS with the JSON binding.

- **InitiateAuthentication.** With the SM-DP+ address and OID checks, and `euiccInfo1` when the IPA does not send it.
- **AuthenticateClient.** With `ctxParams1` generation and Profile Metadata verification, when the IPA asks for them.
- **GetBoundProfilePackage.**
- **HandleNotification.** Profile installation results to the SM-DP+ of the download, and other notifications to their notification address.
- **CancelSession.**

### Profile download (SGP.32 §3.2.3)

- **Direct download.** With an activation code.
- **Indirect download.** With an activation code.
- **IPA capabilities.** `eimDownloadDataHandling`, `eimCtxParams1Generation`, `eimProfileMetadataVerification` and `minimizeEsipaBytes`.

### Certificates and TLS (SGP.32 §2.6.3)

| Item | Value |
| --- | --- |
| eIM signing key | NIST P-256 |
| eUICC certificate chains | Variant O |
| ESipa TLS versions | 1.2 and 1.3 |
| ESipa TLS 1.2 cipher suites | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` |
| ES9+' TLS versions | 1.2 and 1.3 |
| TLS groups | `secp256r1` |
| Revocation | CRLs of each CI, downloaded from the distribution points or read from files |

## Not supported

Requirements of the eIM role of SGP.32 v1.3 that Ella eIM does not meet.

- **Profile Metadata verification against the Rules Authorisation Table.** When the IPA does not verify the Profile Metadata, Ella eIM refuses any profile with a Profile Policy Rule, instead of checking the rules against the Rules Authorisation Table and the installed profiles (§3.2.3.2).
