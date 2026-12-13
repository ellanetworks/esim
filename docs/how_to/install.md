---
description: Install Ella eSIM with snap, Docker, Kubernetes, or a binary.
---

# Install

Choose one of the installation methods below.

=== "Snap"

    Install the snap:

    ```sh
    sudo snap install ella-esim --channel=0.0/edge
    ```

    Start the service:

    ```sh
    sudo snap start --enable ella-esim.esimd
    ```

    Edit the configuration file at `/var/snap/ella-esim/common/esim.yaml`, then restart the service:

    ```sh
    sudo snap restart ella-esim.esimd
    ```

=== "Docker"

    Write a [configuration file](../reference/config_file.md) to `esim.yaml`, with `db.path` set to `/data/esim.db`.

    Start the container:

    ```sh
    docker run -d --name ella-esim \
      -p 5040:5040 \
      -v "$PWD/esim.yaml:/esim.yaml:ro" \
      -v ella-esim-data:/data \
      ghcr.io/ellanetworks/ella-esim:v0.0.1
    ```

=== "Kubernetes"

    Install the chart:

    ```sh
    kubectl create namespace ella
    kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
    helm install ella-esim oci://ghcr.io/ellanetworks/charts/ella-esim --namespace ella
    ```

=== "Binary"

    Download and extract the release tarball for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/v0.0.1/ella-esim-linux-amd64.tar.gz
    tar -xzf ella-esim-linux-amd64.tar.gz
    cd ella-esim-linux-amd64
    ```

    Start Ella eSIM:

    ```sh
    ./esim --config esim.yaml
    ```

Open `http://<host>:5040` in a browser and create the first user.
