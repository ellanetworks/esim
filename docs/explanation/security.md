---
description: Which certificates Ella eSIM uses and which eUICCs it supports.
---

# Security

## Certificate issuers

An eUICC only accepts an SM-DP+ whose certificates come from a certificate issuer (CI) it trusts. Production eUICCs trust the GSMA CI. Test eUICCs trust test CIs, such as the SGP.26 test CI.

[Lab certificates](../how_to/mint_lab_certificates.md) work with test eUICCs only. A production SM-DP+ needs certificates issued under the GSMA CI.

## Supported eUICCs

Ella eSIM implements SGP.22 v2.5 with variant O certificates on NIST P-256. eUICCs that only support Brainpool curves or v3 certificate chains cannot download.

## Known limitations

Ella eSIM does not check certificate revocation.
