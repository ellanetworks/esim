---
description: Install Ella eIM with snap, Docker, Kubernetes, or a binary.
---

# Install

## Prerequisites

- **eIM ID**: the FQDN that IPAs reach Ella eIM at, such as `eim.example.com`.
- **ESipa TLS certificate**: CERT.EIM.TLS for the eIM ID, with a NIST P-256 key, in `esipa.pem` and `esipa.key`.
- **CI certificate**: the certificate issuer (CI) of the eUICCs, in `ci.pem`.

## Install

Choose one of the installation methods below.

=== "Snap"

    Install the snap:

    ```sh
    sudo snap install ella-esim
    ```

    Copy the certificates:

    ```sh
    sudo cp esipa.pem esipa.key ci.pem /var/snap/ella-esim/common/eim/
    ```

    Edit the configuration file at `/var/snap/ella-esim/common/eim.yaml`, and set `eim.id` to the eIM ID.

    Start the service:

    ```sh
    sudo snap start --enable ella-esim.eimd
    ```

=== "Docker"

    Copy the certificates to `eim/`, and generate the eIM signing key:

    ```sh
    mkdir eim
    cp esipa.pem esipa.key ci.pem eim/
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out eim/eim.key
    ```

    Write a [configuration file](../reference/config_file.md) to `eim.yaml`:

    ```yaml
    db:
      path: /data/eim.db
    eim:
      id: eim.example.com
    esipa:
      tls:
        cert: /etc/eim/esipa.pem
        key: /etc/eim/esipa.key
    signing:
      file:
        path: /etc/eim/eim.key
    trust:
      ci_certificates:
        - /etc/eim/ci.pem
    ```

    Start the container:

    ```sh
    docker run -d --name ella-eim \
      -p 5050:5050 -p 5051:5051 \
      -v "$PWD/eim.yaml:/eim.yaml:ro" \
      -v "$PWD/eim:/etc/eim:ro" \
      -v ella-eim-data:/data \
      ghcr.io/ellanetworks/ella-eim:v0.0.1
    ```

=== "Kubernetes"

    Create the namespace:

    ```sh
    kubectl create namespace ella
    kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
    ```

    Create Secrets with the ESipa TLS certificate and the CI certificate:

    ```sh
    kubectl -n ella create secret tls ella-eim-esipa --cert=esipa.pem --key=esipa.key
    kubectl -n ella create secret generic ella-eim-ci --from-file=ci.pem
    ```

    Install the chart:

    ```sh
    helm install ella-eim oci://ghcr.io/ellanetworks/charts/ella-eim --namespace ella \
      --set eim.id=eim.example.com \
      --set esipa.tls.secretName=ella-eim-esipa \
      --set trust.ci.secretName=ella-eim-ci
    ```

    Point `eim.example.com` at the address of the `ella-eim-esipa` Service. IPAs reach ESipa on port `443`.

    ```sh
    kubectl -n ella get service ella-eim-esipa
    ```

=== "Binary"

    Download and extract the release tarball for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/v0.0.1/ella-eim-linux-amd64.tar.gz
    tar -xzf ella-eim-linux-amd64.tar.gz
    cd ella-eim-linux-amd64
    ```

    Copy the certificates, and generate the eIM signing key:

    ```sh
    sudo install -d -m 0700 -o "$USER" /etc/eim
    cp esipa.pem esipa.key ci.pem /etc/eim/
    ./eim keys generate -out /etc/eim/eim.key
    ```

    Edit `eim.yaml`, and set `eim.id` to the eIM ID.

    Start Ella eIM:

    ```sh
    ./eim start --config eim.yaml
    ```

Open `http://<host>:5050` in a browser and create the first user.
