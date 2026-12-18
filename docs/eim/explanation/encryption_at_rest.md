---
description: What Ella eIM encrypts on disk, where its encryption key lives, and what that protects against.
---

# Encryption at Rest

Ella eIM encrypts its secrets before writing them to disk. Encryption is always on, and needs no action.

## What is encrypted

- The key that signs logins
- The key that protects single sign-on logins in progress
- The client secret of the single sign-on identity provider

## The encryption key

One key protects everything. It lives in one of two places:

- **A key file.** Ella eIM creates it next to the database.
- **An HSM.** The key never leaves the device. See [Use an HSM](../how_to/use_an_hsm.md).

The eIM signing key is not in the database. It stays in its own file or on the HSM.

## Backups

Backups are encrypted and never hold the key. Keep a copy of the key apart from the backups. See [Backup and Restore](../how_to/back_up_and_restore.md).

## Locked state

When Ella eIM can't use its key at startup, it is locked: it refuses logins until the key is back.

## Rotating and changing the key

Ella eIM encrypts secrets with data keys that it creates and stores in its database, locked by the encryption key.

- [Rotating](../reference/api/encryption.md) replaces the data keys and re-encrypts older values in the background.
- [Changing the key](../how_to/change_the_encryption_key.md) replaces the encryption key itself, for example after a host is compromised.
