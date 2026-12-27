# Upgrade

This guide upgrades Ella SM-DP+ to a new release.

## Prerequisites

- **Target release**: its version, such as `v0.0.2`.

## 1\. Upgrade

Refresh the snap:

```
sudo snap refresh ella-esim
```

From a release with `/var/snap/ella-esim/common/esim.yaml`, the refresh renames it to `smdpp.yaml` and enables `ella-esim.smdppd`.

Remove the container:

```
docker rm -f ella-esim
```

Start the container with the target release:

```
docker run -d --name ella-esim \
  -p 5040:5040 \
  -v "$PWD/smdpp.yaml:/smdpp.yaml:ro" \
  -v ella-esim-data:/data \
  ghcr.io/ellanetworks/ella-smdpp:<version>
```

1. Upgrade the chart, with the target release without its `v`, such as `0.0.2`:

   ```
   helm upgrade ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <chart-version> --namespace ella --reuse-values
   ```

   For a release installed from the `ella-esim` chart, keep its resource names, and so its data volume:

   ```
   helm upgrade ella-esim oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <chart-version> --namespace ella --reset-then-reuse-values --set nameOverride=ella-esim
   ```
2. Wait for the rollout:

   ```
   kubectl -n ella rollout status statefulset/ella-smdpp
   ```

   For a release installed from the `ella-esim` chart, the StatefulSet is `ella-esim`.

Download and extract the target release for your architecture:

```
curl -fsSLO https://github.com/ellanetworks/esim/releases/download/<version>/ella-smdpp-linux-amd64.tar.gz
tar -xzf ella-smdpp-linux-amd64.tar.gz
cd ella-smdpp-linux-amd64
```

Stop Ella SM-DP+, then start it:

```
./smdpp --config smdpp.yaml
```

## 2\. Verify

Check the running version in the UI's top bar.
