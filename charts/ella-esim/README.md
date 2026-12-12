# Ella eSIM Helm Chart

[Ella eSIM](https://docs.ellanetworks.com/esim/) is an SM-DP+ for remote eSIM provisioning. This chart deploys Ella eSIM as a standalone node.

## Install

```bash
kubectl create namespace ella
kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
helm install ella-esim oci://ghcr.io/ellanetworks/charts/ella-esim --namespace ella
```

See [Install](https://docs.ellanetworks.com/esim/how_to/install/).

## Values

| Key | Default | Description |
|-----|---------|-------------|
| `config` | logging at `info` | [Configuration file](https://docs.ellanetworks.com/esim/reference/config_file/) content, merged over the database, API and encryption settings that the chart sets. |
| `service.type` | `ClusterIP` | Type of the `<release>` Service, for the API on port `5040`. |
| `service.externalTrafficPolicy` | | External traffic policy, when `service.type` is `NodePort` or `LoadBalancer`. |
| `service.annotations` | `{}` | Annotations of the `<release>` Service. |
| `api.tls.secretName` | | `kubernetes.io/tls` Secret for HTTPS served by the pod itself. The probes and `helm test` then use HTTPS. With an Ingress, set the controller's annotation for HTTPS to the backend. |
| `encryption.secretName` | | Secret that holds the encryption key in its `key` key. Without it, the chart generates the key in the `<release>-encryption` Secret, which uninstalling the release keeps. Required with `helm template` and tools that render with it, such as Argo CD, which generate a new key on every render. Unused when `config.encryption.key` is set. |
| `encryption.previousSecretName` | | Secret that holds the previous encryption key in its `key` key, while changing the encryption key. |
| `ingress.enabled` | `false` | Create an Ingress that exposes the API and UI. |
| `ingress.className` | | IngressClass name. Empty uses the cluster default. |
| `ingress.host` | | Host name of the API and UI. Required when the Ingress is enabled. |
| `ingress.annotations` | `{}` | Ingress annotations, e.g. for cert-manager. |
| `ingress.tls` | `[]` | Ingress TLS entries, each with `secretName` and `hosts`. |
| `networkPolicy.enabled` | `true` | Create a NetworkPolicy that admits the API from the peers in its `from` list, or from anywhere when the list is empty. |
| `networkPolicy.api.from` | `[]` | NetworkPolicyPeers admitted to the API port `5040`. Empty admits any source. `helm test` and Prometheus scrapes reach this port. |
| `serviceMonitor.enabled` | `false` | Create a Prometheus Operator ServiceMonitor for `/api/v1/metrics` on the `<release>` Service. |
| `serviceMonitor.interval` | `30s` | Scrape interval. |
| `serviceMonitor.labels` | `{}` | Extra ServiceMonitor labels. |
| `persistence.size` | `10Gi` | Size of the data volume. |
| `persistence.storageClassName` | default StorageClass | StorageClass of the data volume. |
| `resources` | 500m CPU, 256 MiB requested; 2 CPU, 512 MiB limit | Container resources. |
| `image.repository` | `ghcr.io/ellanetworks/ella-esim` | Image repository. |
| `image.tag` | chart `appVersion` | Image tag. |
| `image.tagSuffix` | | Suffix appended to the image tag. `-ubi` selects the image based on the Red Hat Universal Base Image. |
| `image.digest` | | Image digest. Takes precedence over `image.tag`. |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy. |
| `imagePullSecrets` | `[]` | Image pull secrets. |
| `serviceAccount.create` | `true` | Create a service account. |
| `serviceAccount.name` | `<release>` | Service account name. |
| `serviceAccount.annotations` | `{}` | Service account annotations. |
| `nodeSelector` | `{}` | Node selector. |
| `tolerations` | `[]` | Tolerations. |
| `affinity` | `{}` | Affinity. |
| `priorityClassName` | | Priority class. |
| `podAnnotations` | `{}` | Extra pod annotations. |
| `podLabels` | `{}` | Extra pod labels. |
| `nameOverride` | | Overrides the chart name. |
| `fullnameOverride` | | Overrides the resource name prefix. |
| `tests.image.repository` | `registry.access.redhat.com/ubi10/ubi-minimal` | Image of the `helm test` pod. |
| `tests.image.tag` | `10.2` | Tag of the `helm test` image. |
