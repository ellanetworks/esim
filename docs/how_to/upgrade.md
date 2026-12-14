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

=== "Docker"

    Remove the container:

    ```sh
    docker rm -f ella-esim
    ```

    Start the container with the target release:

    ```sh
    docker run -d --name ella-esim \
      -p 5040:5040 \
      -v "$PWD/esim.yaml:/esim.yaml:ro" \
      -v ella-esim-data:/data \
      ghcr.io/ellanetworks/ella-esim:<version>
    ```

=== "Kubernetes"

    1. Upgrade the chart, with the target release without its `v`, such as `0.0.2`:

        ```sh
        helm upgrade ella-esim oci://ghcr.io/ellanetworks/charts/ella-esim --version <chart-version> --namespace ella --reuse-values
        ```

    2. Wait for the rollout:

        ```sh
        kubectl -n ella rollout status statefulset/ella-esim
        ```

=== "Binary"

    Download and extract the target release for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/<version>/ella-esim-linux-amd64.tar.gz
    tar -xzf ella-esim-linux-amd64.tar.gz
    cd ella-esim-linux-amd64
    ```

    Stop Ella eSIM, then start it:

    ```sh
    ./esim --config esim.yaml
    ```

## 2. Verify

Check the running version in the UI's top bar.
