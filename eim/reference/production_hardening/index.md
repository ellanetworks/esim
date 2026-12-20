# Production Hardening

This reference document lists what a site running Ella eIM in production provides and configures.

## Deployment

Where Ella eIM runs.

- **Deploy on a production-grade system**: Ensure your system meets the [system requirements](<https://docs.ellanetworks.com/esim/eim/reference/system_reqs/index.md>).
- **Run one instance per eIM identity**: Ella eIM holds one eIM identity and does not separate tenants.
- **Keep test and live apart**: Run test eUICCs on a separate instance, with a separate signing key, database and HSM partition.
- **Isolate the API**: Restrict the API port to the operations network. Expose only the ESipa port to devices. See [Connectivity](<https://docs.ellanetworks.com/esim/eim/reference/connectivity/index.md>).
- **Protect against denial of service**: Place the ESipa port behind a firewall and DDoS protection.
- **Initialize before exposing**: Create the first user before the API is reachable from other hosts.

## Keys and HSM

Where Ella eIM keeps its private keys and its encryption key.

- **Use a certified HSM**: FIPS 140-2 level 3, FIPS 140-3 level 3, or Common Criteria EAL4+ with AVA\_VAN.5. See [HSMs](<https://docs.ellanetworks.com/esim/eim/reference/system_reqs/index.md#hsms>).
- **Keep the signing key on the HSM**: Set `signing.type` to `pkcs11` in the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>) before onboarding devices. See [Use an HSM](<https://docs.ellanetworks.com/esim/eim/how_to/use_an_hsm/index.md>).
- **Keep the encryption key on the HSM**: Set `encryption.key.type` to `pkcs11`.
- **Generate keys in the HSM**: Generate SK.EIM.ECDSA and the encryption key inside the HSM, under dual control.
- **Dedicate the HSM partition**: Use the partition for Ella eIM only.
- **Protect the HSM PIN file**: Make it readable only by the user that runs Ella eIM.
- **Protect the file keys**: Make the signing key file, the ESipa TLS key and the API TLS key readable only by the user that runs Ella eIM.

## Certificates

Which certificates Ella eIM uses and how they are kept current.

- **Use GSMA CI certificates**: List the GSMA CI in `trust.ci_certificates`, to verify production eUICCs and SM-DP+s.
- **Use a NIST P-256 ESipa certificate**: Issue CERT.EIM.TLS with a NIST P-256 key, for the `eim.fqdn`, or the `eim.id` with `eim.id_type: fqdn`. Ella eIM refuses to start with any other key.
- **Renew the TLS certificate in time**: Replace CERT.EIM.TLS before it expires. When devices trust it through `-trusted-tls-certificate` of [`eim config-data export`](<https://docs.ellanetworks.com/esim/eim/reference/cli/index.md#eim-config-data-export>), update their eIM Configuration Data first.
- **Restart after replacing a certificate**: Ella eIM reads certificates and keys at startup.
- **Alert on expiry**: Alert on `ellaesim_crl_next_update_timestamp_seconds`. See [Observability](<https://docs.ellanetworks.com/esim/eim/reference/observability/index.md>).
- **Keep CRLs reachable**: Allow outbound HTTP to the CRL distribution points, or refresh the files in `trust.crl_files`.

## TLS

How clients reach Ella eIM.

- **Use TLS for the API**: Set `api.tls` in the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>). Use a certificate from a trusted Certificate Authority (CA).
- **Terminate ESipa TLS in Ella eIM**: Pass ESipa traffic through to Ella eIM without TLS termination.

## Access

Who can use Ella eIM.

- **Use single sign-on**: [Configure single sign-on](<https://docs.ellanetworks.com/esim/eim/how_to/configure_single_sign_on/index.md>) with an identity provider that enforces multi-factor authentication and a password policy.
- **Grant the least role**: Give Admin to few users. Give Network Manager to operations users, Auditor to audit log reviewers, and Read Only to the rest. Do not give Admin to an Auditor. See [Roles](<https://docs.ellanetworks.com/esim/eim/reference/api/index.md#roles>).
- **Set an expiry on API tokens**: Set `expires_at` when creating API tokens. See [Users](<https://docs.ellanetworks.com/esim/eim/reference/api/users/index.md>).
- **Shorten single sign-on sessions**: Set `session_lifetime_seconds` to one working day or less. See [Single Sign-On](<https://docs.ellanetworks.com/esim/eim/reference/api/oidc/index.md>).
- **Shorten password sessions**: Set `password_session_lifetime_seconds` to one working day or less, and `idle_timeout_seconds` to 15 minutes or less. See [Sessions](<https://docs.ellanetworks.com/esim/eim/reference/api/sessions/index.md>).

## Audit Logs

How audit logs are kept.

- **Set logging level to info**: Ella eIM writes each audit event to standard output at `info`.
- **Forward audit logs**: Ship standard output to a write-once store outside the control of Ella eIM admins.
- **Set the retention**: Set the [audit log retention](<https://docs.ellanetworks.com/esim/eim/reference/api/audit_logs/index.md#update-audit-log-retention-policy>) to the period agreed with your customers.
- **Synchronise the clock**: Run NTP on the host.

## Data

How data at rest is protected.

- **Encrypt the disk**: Encrypt the disk that holds the database.
- **Keep the encryption key apart from the data**: Store the [encryption key](<https://docs.ellanetworks.com/esim/eim/explanation/encryption_at_rest/index.md>) on an HSM, or on another mount than the database.
- **Lock memory**: Check that Ella eIM logs `memory locked` at startup. Set `LimitMEMLOCK=infinity` on a systemd service, and run Docker with `--ulimit memlock=-1`.
- **Disable core dumps**: Set `LimitCORE=0` on a systemd service, run Docker with `--ulimit core=0`, and leave `GOTRACEBACK` unset.
- **Run without swap or with encrypted swap**: Disable swap on the host, or encrypt it.

## Backups

How data is recovered.

- **Back up the database**: [Back up](<https://docs.ellanetworks.com/esim/eim/how_to/back_up_and_restore/index.md#backup>) the database on a **daily** basis. Retain backups for the period agreed with your customers.
- **Encrypt backups**: Encrypt backups and store them apart from the system.
- **Keep an offline copy of the encryption key**: Store it apart from the backups. See [Backup and Restore](<https://docs.ellanetworks.com/esim/eim/how_to/back_up_and_restore/index.md#back-up-the-encryption-key>).
- **Keep an offline copy of the signing key**: When it is a file, store a copy apart from the backups. Backups do not hold it.

## Operations

How Ella eIM is run and changed.

- **Monitor metrics and logs**: Operate an external observability stack to collect and alert on the metrics and logs of Ella eIM. See [Observability](<https://docs.ellanetworks.com/esim/eim/reference/observability/index.md>).
