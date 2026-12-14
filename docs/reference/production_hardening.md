---
description: Reference for operating Ella eSIM in production.
---

# Production Hardening

This reference document lists what a site running Ella eSIM in production provides and configures.

## Deployment

Where Ella eSIM runs.

- **Deploy on a production-grade system**: Ensure your system meets the [system requirements](system_reqs.md).
- **Run one instance per operator**: Ella eSIM holds one SM-DP+ identity and does not separate tenants.
- **Keep test and live apart**: Run [lab certificates](../how_to/mint_lab_certificates.md) and test profiles on a separate instance, with a separate database and HSM partition.
- **Isolate the API**: Restrict the API port to the operations network. Expose only the ES9+ port to LPAs. See [Connectivity](connectivity.md).
- **Keep the client address**: Deliver the LPA address to the ES9+ port. See [Load balancers](connectivity.md#load-balancers).
- **Protect against denial of service**: Place the ES9+ port behind a firewall and DDoS protection.
- **Initialize before exposing**: Create the first user before the API is reachable from other hosts.

## Keys and HSM

Where Ella eSIM keeps its private keys and its encryption key.

- **Use a certified HSM**: FIPS 140-2 level 3, FIPS 140-3 level 3, or Common Criteria EAL4+ with AVA_VAN.5. See the [validated HSMs](system_reqs.md#hsms).
- **Keep the profile binding key on the HSM**: Set `signing.dppb.type` to `pkcs11` in the [configuration file](config_file.md). See [Use an HSM](../how_to/use_an_hsm.md).
- **Keep session keys on the HSM**: Use an HSM that allows the session key mechanisms. Check that Ella eSIM logs `session_keys` set to `hsm` at startup.
- **Keep the encryption key on the HSM**: Set `encryption.key.type` to `pkcs11`.
- **Generate keys in the HSM**: Generate SK.DPpb and the encryption key inside the HSM, under dual control.
- **Dedicate the HSM partition**: Use the partition for Ella eSIM only.
- **Protect the HSM PIN file**: Make it readable only by the user that runs Ella eSIM.
- **Protect the file keys**: Make SK.DPauth, SK.DP.TLS and the API TLS key readable only by the user that runs Ella eSIM.

## Certificates

Which certificates Ella eSIM uses and how they are kept current.

- **Use GSMA CI certificates**: Use CERT.DPauth, CERT.DPpb and CERT.DP.TLS issued under the GSMA CI.
- **Renew the TLS certificate in time**: CERT.DP.TLS has a validity of at most 200 days, 100 days when issued from 15 March 2027, and 47 days when issued after 14 March 2029, per SGP.14.
- **Restart after replacing a certificate**: Ella eSIM reads certificates and keys at startup.
- **Alert on expiry**: Alert on `ellaesim_certificate_expiry_timestamp_seconds` and `ellaesim_crl_next_update_timestamp_seconds`. See [Observability](observability.md).
- **Keep CRLs reachable**: Allow outbound HTTP to the CRL distribution points, or refresh the files in `smdp.crl_files`.

## TLS

How clients reach Ella eSIM.

- **Use TLS for the API**: Set `api.tls` in the [configuration file](config_file.md). Use a certificate from a trusted Certificate Authority (CA).
- **Terminate ES9+ TLS in Ella eSIM**: Pass ES9+ traffic through to Ella eSIM without TLS termination.

## Access

Who can use Ella eSIM.

- **Use single sign-on**: [Configure single sign-on](../how_to/configure_single_sign_on.md) with an identity provider that enforces multi-factor authentication and a password policy: length, complexity, regular change, and no re-use.
- **Grant the least role**: Give Admin to few users. Give Network Manager to operations users and Read Only to the rest. See [Roles](api/index.md#roles).
- **Set an expiry on API tokens**: Set `expires_at` when creating API tokens. See [Users](api/users.md).
- **Review accounts**: Reconcile users and API tokens against your list of authorised users on a regular basis. Remove leavers on their last day.
- **Shorten single sign-on sessions**: Set `session_lifetime_seconds` to one working day or less. See [Single Sign-On](api/oidc.md).
- **Lock workstations**: Lock unattended workstations after a few minutes. A password login session lasts 30 days.

## Audit Logs

How audit logs are kept.

- **Set logging level to info**: Ella eSIM writes each audit event to standard output at `info`.
- **Forward audit logs**: Ship standard output to a write-once store outside the control of Ella eSIM admins.
- **Set the retention**: Set the [audit log retention](api/audit_logs.md#update-audit-log-retention-policy) to the period agreed with your customers.
- **Synchronise the clock**: Run NTP on the host.
- **Review audit logs**: Review audit logs weekly. Restrict access to the log store to reviewers who are not Ella eSIM admins.

## Data

How data at rest is protected.

- **Encrypt the disk**: Encrypt the disk that holds the database.
- **Keep the encryption key apart from the data**: Store the [encryption key](../explanation/encryption_at_rest.md) on an HSM, or on another mount than the database.
- **Keep data in certified sites**: Store the database, backups and replicas only in SAS-SM certified sites.

## Backups

How data is recovered.

- **Back up the database**: [Back up](../how_to/back_up_and_restore.md#backup) the database on a **daily** basis. Retain backups for the period agreed with your customers.
- **Encrypt backups**: Encrypt backups and store them apart from the system.
- **Keep an offline copy of the encryption key**: Store it apart from the backups. See [Backup and Restore](../how_to/back_up_and_restore.md#back-up-the-encryption-key).
- **Test restores**: Restore a backup on a test instance at least once a year.

## Operations

How Ella eSIM is run and changed.

- **Monitor metrics and logs**: Operate an external observability stack to collect and alert on the metrics and logs of Ella eSIM. See [Observability](observability.md).
- **Track the running version**: Record each upgrade in your change process. `ellaesim_build_info` reports the running version.
- **Apply updates**: Upgrade to the latest release of Ella eSIM within your patch timescales.
