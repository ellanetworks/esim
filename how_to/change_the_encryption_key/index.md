# Change the Encryption Key

This guide replaces the [encryption key](<https://docs.ellanetworks.com/esim/explanation/encryption_at_rest/index.md>) of a running Ella SM-DP+ deployment.

## 1\. Switch to the new key

1. Keep the current key as the previous key, and create a new one:

   ```
   sudo mv /var/snap/ella-esim/common/encryption.key /var/snap/ella-esim/common/encryption-previous.key
   openssl rand -base64 32 | sudo install -m 0600 /dev/stdin /var/snap/ella-esim/common/encryption.key
   ```
2. Add to `/var/snap/ella-esim/common/smdpp.yaml`:

   ```
   encryption:
     previous_key:
       file:
         path: /var/snap/ella-esim/common/encryption-previous.key
   ```
3. Restart Ella SM-DP+:

   ```
   sudo snap restart ella-esim.smdppd
   ```

## 2\. Verify

Ella SM-DP+ logs the audit event `retire_encryption_key`:

```
sudo snap logs -n all ella-esim.smdppd | grep retire_encryption_key
```

## 3\. Remove the previous key

1. Remove the `encryption` block from `smdpp.yaml`.
2. Restart Ella SM-DP+:

   ```
   sudo snap restart ella-esim.smdppd
   ```
3. Move `encryption-previous.key` off the host. Keep it as long as you keep backups taken before the change.

To restart Ella SM-DP+:

```
kubectl -n ella delete pod ella-smdpp-0
kubectl -n ella wait --for=condition=Ready pod/ella-smdpp-0 --timeout=10m
```

## 1\. Keep the current key as the previous key

```
kubectl -n ella get secret ella-smdpp-encryption -o jsonpath='{.data.key}' | base64 -d > encryption-previous.key
kubectl -n ella create secret generic ella-smdpp-encryption-previous --from-file=key=encryption-previous.key
helm upgrade ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <current-version> --namespace ella --reuse-values \
  --set encryption.previousSecretName=ella-smdpp-encryption-previous
```

Restart Ella SM-DP+.

## 2\. Replace the key

```
kubectl -n ella create secret generic ella-smdpp-encryption --from-literal=key="$(openssl rand -base64 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
```

Restart Ella SM-DP+.

## 3\. Verify

Ella SM-DP+ logs the audit event `retire_encryption_key`:

```
kubectl -n ella logs ella-smdpp-0 | grep retire_encryption_key
```

## 4\. Remove the previous key

```
helm upgrade ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <current-version> --namespace ella --reuse-values \
  --set encryption.previousSecretName=
```

Restart Ella SM-DP+.

Delete the Secret:

```
kubectl -n ella delete secret ella-smdpp-encryption-previous
```

Keep `encryption-previous.key` as long as you keep backups taken before the change.
