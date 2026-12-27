# Install

Choose one of the installation methods below.

Install the snap:

```
sudo snap install ella-esim
```

Copy the ESipa TLS certificate and key, and the CI certificate of your eUICCs:

```
sudo cp esipa.pem esipa.key ci.pem /var/snap/ella-esim/common/eim/
```

Edit the configuration file at `/var/snap/ella-esim/common/eim.yaml`, and set `eim.id` to the eIM ID.

Start the service:

```
sudo snap start --enable ella-esim.eimd
```

Copy the ESipa TLS certificate and key, and the CI certificate of your eUICCs, to `eim/`, and generate the eIM signing key:

```
mkdir eim
cp esipa.pem esipa.key ci.pem eim/
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out eim/eim.key
```

Write a [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>) to `eim.yaml`:

```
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

```
docker run -d --name ella-eim \
  -p 5050:5050 -p 5051:5051 \
  -v "$PWD/eim.yaml:/eim.yaml:ro" \
  -v "$PWD/eim:/etc/eim:ro" \
  -v ella-eim-data:/data \
  ghcr.io/ellanetworks/ella-eim:v0.0.1
```

Create the namespace:

```
kubectl create namespace ella
kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
```

Create Secrets with the ESipa TLS certificate and the CI certificate:

```
kubectl -n ella create secret tls ella-eim-esipa --cert=esipa.pem --key=esipa.key
kubectl -n ella create secret generic ella-eim-ci --from-file=ci.pem
```

Install the chart:

```
helm install ella-eim oci://ghcr.io/ellanetworks/charts/ella-eim --namespace ella \
  --set eim.id=eim.example.com \
  --set esipa.tls.secretName=ella-eim-esipa \
  --set trust.ci.secretName=ella-eim-ci
```

Point `eim.example.com` at the address of the `ella-eim-esipa` Service. IPAs reach ESipa on port `443`.

```
kubectl -n ella get service ella-eim-esipa
```

Download and extract the release tarball for your architecture:

```
curl -fsSLO https://github.com/ellanetworks/esim/releases/download/v0.0.1/ella-eim-linux-amd64.tar.gz
tar -xzf ella-eim-linux-amd64.tar.gz
cd ella-eim-linux-amd64
```

Copy the ESipa TLS certificate and key, and the CI certificate of your eUICCs, and generate the eIM signing key:

```
sudo install -d -m 0700 -o "$USER" /etc/eim
cp esipa.pem esipa.key ci.pem /etc/eim/
./eim keys generate -out /etc/eim/eim.key
```

Edit `eim.yaml`, and set `eim.id` to the eIM ID.

Start Ella eIM:

```
./eim start --config eim.yaml
```

Open `http://<host>:5050` in a browser and create the first user.
