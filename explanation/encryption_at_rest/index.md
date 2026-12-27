# Encryption at Rest

Ella SM-DP+ encrypts profile secrets and its own secrets before writing them to disk. Encryption is always on, and needs no action.

## What is encrypted

- Profile Ki and OPc values
- Profile PIN, PUK and ADM codes, protected profile packages, and their profile protection keys
- The matching IDs, confirmation code hashes and bound profile packages of download orders
- The key that signs logins

## The encryption key

One key protects everything. It lives in one of two places:

- **A key file.** Ella SM-DP+ creates it next to the database. On Kubernetes, it comes from a Secret.
- **An HSM.** The key never leaves the device. See [Use an HSM](<https://docs.ellanetworks.com/esim/how_to/use_an_hsm/index.md>).

## Backups

Backups are encrypted and never hold the key. Keep a copy of the key apart from the backups. See [Back Up and Restore](<https://docs.ellanetworks.com/esim/how_to/back_up_and_restore/index.md>).

## Locked state

When Ella SM-DP+ can't use its key at startup, it is locked: it refuses logins and downloads until the key is back.

## Rotating and changing the key

Ella SM-DP+ encrypts secrets with data keys that it creates and stores in its database, locked by the encryption key.

- [Rotating](<https://docs.ellanetworks.com/esim/reference/api/encryption/index.md>) replaces the data keys and re-encrypts older values in the background.
- [Changing the key](<https://docs.ellanetworks.com/esim/how_to/change_the_encryption_key/index.md>) replaces the encryption key itself, for example after a host is compromised.
