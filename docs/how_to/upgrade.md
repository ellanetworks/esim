---
description: Step-by-step instructions to upgrade Ella eSIM to a new release.
---

# Upgrade

This guide upgrades Ella eSIM to a new release.

## Prerequisites

- **Ella eSIM**: installed, as in [Install](install.md).
- **Target release**: its version, such as `v0.0.2`.

## 1. Upgrade

=== "Snap"

    Refresh the snap:

    ```sh
    sudo snap refresh ella-esim
    ```

    From a release with `/var/snap/ella-esim/common/esim.yaml`, the refresh renames it to `smdpp.yaml` and enables `ella-esim.smdppd`.

=== "Docker"

    Remove the container:

    ```sh
    docker rm -f ella-esim
    ```

    Start the container with the target release:

    ```sh
    docker run -d --name ella-esim \
      -p 5040:5040 \
      -v "$PWD/smdpp.yaml:/smdpp.yaml:ro" \
      -v ella-esim-data:/data \
      ghcr.io/ellanetworks/ella-smdpp:<version>
    ```

=== "Kubernetes"

    1. Upgrade the chart, with the target release without its `v`, such as `0.0.2`:

        ```sh
        helm upgrade ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <chart-version> --namespace ella --reuse-values
        ```

        For a release installed from the `ella-esim` chart, keep its resource names, and so its data volume:

        ```sh
        helm upgrade ella-esim oci://ghcr.io/ellanetworks/charts/ella-smdpp --version <chart-version> --namespace ella --reset-then-reuse-values --set nameOverride=ella-esim
        ```

    2. Wait for the rollout:

        ```sh
        kubectl -n ella rollout status statefulset/ella-smdpp
        ```

        For a release installed from the `ella-esim` chart, the StatefulSet is `ella-esim`.

=== "Binary"

    Download and extract the target release for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/<version>/ella-smdpp-linux-amd64.tar.gz
    tar -xzf ella-smdpp-linux-amd64.tar.gz
    cd ella-smdpp-linux-amd64
    ```

    Stop Ella eSIM, then start it:

    ```sh
    ./smdpp --config smdpp.yaml
    ```

## 2. Verify

Check the running version in the UI's top bar.
