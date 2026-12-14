---
description: Install Ella eSIM with snap, Docker, Kubernetes, or a binary.
---

# Install

Choose one of the installation methods below.

=== "Snap"

    Install the snap:

    ```sh
    sudo snap install ella-esim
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

    Create the namespace:

    ```sh
    kubectl create namespace ella
    kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
    ```

    Create Secrets with the CI certificate, its CRL and the SM-DP+ certificates. For test eUICCs, see [Mint Lab Certificates](mint_lab_certificates.md).

    ```sh
    kubectl -n ella create secret generic ella-esim-ci --from-file=ci.pem --from-file=ci.crl
    kubectl -n ella create secret tls ella-esim-dpauth --cert=dpauth.pem --key=dpauth.key
    kubectl -n ella create secret tls ella-esim-dppb --cert=dppb.pem --key=dppb.key
    kubectl -n ella create secret tls ella-esim-dptls --cert=dptls.pem --key=dptls.key
    ```

    Write `values.yaml`:

    ```yaml
    smdp:
      address: smdp.example.com
      ci:
        secretName: ella-esim-ci
        crlFiles:
          - ci.crl
    signing:
      dpauth:
        secretName: ella-esim-dpauth
      dppb:
        secretName: ella-esim-dppb
    es9plus:
      enabled: true
      tls:
        secretName: ella-esim-dptls
    ```

    Install the chart:

    ```sh
    helm install ella-esim oci://ghcr.io/ellanetworks/charts/ella-esim --namespace ella -f values.yaml
    ```

    Point `smdp.example.com` at the address of the `ella-esim-es9plus` Service:

    ```sh
    kubectl -n ella get service ella-esim-es9plus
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
