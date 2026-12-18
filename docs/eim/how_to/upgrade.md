---
description: Step-by-step instructions to upgrade Ella eIM to a new release.
---

# Upgrade

This guide upgrades Ella eIM to a new release.

## Prerequisites

- **Ella eIM**: installed, as in [Install](install.md).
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
    docker rm -f ella-eim
    ```

    Start the container with the target release:

    ```sh
    docker run -d --name ella-eim \
      -p 5050:5050 -p 5051:5051 \
      -v "$PWD/eim.yaml:/eim.yaml:ro" \
      -v "$PWD/eim:/etc/eim:ro" \
      -v ella-eim-data:/data \
      ghcr.io/ellanetworks/ella-eim:<version>
    ```

=== "Kubernetes"

    1. Upgrade the chart, with the target release without its `v`, such as `0.0.2`:

        ```sh
        helm upgrade ella-eim oci://ghcr.io/ellanetworks/charts/ella-eim --version <chart-version> --namespace ella --reuse-values
        ```

    2. Wait for the rollout:

        ```sh
        kubectl -n ella rollout status statefulset/ella-eim
        ```

=== "Binary"

    Download and extract the target release for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/<version>/ella-eim-linux-amd64.tar.gz
    tar -xzf ella-eim-linux-amd64.tar.gz
    cd ella-eim-linux-amd64
    ```

    Stop Ella eIM, then start it with your configuration file:

    ```sh
    ./eim start --config eim.yaml
    ```

## 2. Verify

Check the running version in the UI's top bar.
