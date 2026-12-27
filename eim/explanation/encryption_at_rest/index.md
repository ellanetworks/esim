# Encryption at Rest

Ella eIM encrypts its secrets before writing them to disk. Encryption is always on, and needs no action.

## What is encrypted

- The key that signs logins
- The key that protects single sign-on logins in progress
- The client secret of the single sign-on identity provider

## The encryption key

One key protects everything. It lives in one of two places:

- **A key file.** Ella eIM creates it next to the database.
- **An HSM.** The key never leaves the device. See [Use an HSM](<https://docs.ellanetworks.com/esim/eim/how_to/use_an_hsm/index.md>).

The eIM signing key is not in the database. It stays in its own file or on the HSM.

## Backups

Backups are encrypted and never hold the key. Keep a copy of the key apart from the backups. See [Backup and Restore](<https://docs.ellanetworks.com/esim/eim/how_to/back_up_and_restore/index.md>).

## Locked state

When Ella eIM can't use its key at startup, it is locked: it refuses logins until the key is back.

## Rotating and changing the key

Ella eIM encrypts secrets with data keys that it creates and stores in its database, locked by the encryption key.

- [Rotating](<https://docs.ellanetworks.com/esim/eim/reference/api/encryption/index.md>) replaces the data keys and re-encrypts older values in the background.
- [Changing the key](<https://docs.ellanetworks.com/esim/eim/how_to/change_the_encryption_key/index.md>) replaces the encryption key itself, for example after a host is compromised.
