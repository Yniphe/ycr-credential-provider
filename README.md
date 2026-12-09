# Yandex Cloud Kubernetes workload identity providers

This repository contains small, keyless integrations between self-managed
Kubernetes clusters and Yandex Cloud:

- `ycr-credential-provider`: kubelet image credential provider for private YCR
  image pulls.
- `lockbox-eso-provider`: loopback webhook sidecar that lets External Secrets
  Operator read Yandex Lockbox through Workload Identity Federation.
- `openbao-kms-yandex`: OpenBao external KMS plugin for keyless Auto-Unseal
  using Yandex Cloud KMS and Workload Identity Federation.

All components exchange short-lived, projected Kubernetes ServiceAccount
tokens for short-lived Yandex IAM tokens. They never require an authorized
service account key.

## YCR kubelet credential provider

`ycr-credential-provider` lets a self-managed Kubernetes cluster pull private
images from Yandex Container Registry without `imagePullSecrets` or long-lived
service account keys.

It implements the Kubernetes kubelet Credential Provider API. Kubelet passes a
pod-bound Kubernetes ServiceAccount token to the binary, the binary exchanges it
through Yandex Cloud Workload Identity Federation, and kubelet receives a
short-lived IAM token for `cr.yandex`.

> Status: early preview. Review and test the provider in a non-production
> cluster before rollout.

## Requirements

- Kubernetes 1.34 or newer.
- `KubeletServiceAccountTokenForCredentialProviders` enabled (default from
  Kubernetes 1.34).
- A publicly reachable Kubernetes OIDC issuer and JWKS endpoint.
- A Yandex Cloud workload identity federation and federated credential.
- A Yandex Cloud service account with only
  `container-registry.images.puller` on the required registry or repository.

## How it works

```text
kubelet
  -> pod-bound Kubernetes ServiceAccount JWT
  -> ycr-credential-provider
  -> https://auth.yandex.cloud/oauth/token
  -> short-lived Yandex IAM token
  -> kubelet pulls from cr.yandex with username "iam"
```

The Yandex Cloud service account ID is read from this Kubernetes ServiceAccount
annotation by default:

```text
yandex.cloud/federated-yc-service-account-id
```

The annotation name matches Yandex Cloud's workload identity convention.

## Build

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -o bin/ycr-credential-provider \
  ./cmd/ycr-credential-provider
```

## Releases

Pushing a semantic version tag such as `v0.2.0` runs the release workflow. It
tests the tagged source, builds static Linux binaries for `amd64` and `arm64`,
generates `SHA256SUMS`, and publishes the assets to GitHub Releases using the
repository-scoped `GITHUB_TOKEN`.

Download and verify a pinned version before installing it on a node:

```bash
version=v0.1.0
base_url="https://github.com/Yniphe/ycr-credential-provider/releases/download/${version}"

curl --fail --location --remote-name \
  "${base_url}/ycr-credential-provider-linux-amd64"
curl --fail --location --remote-name "${base_url}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
```

The same release also contains `lockbox-eso-provider` and `openbao-kms-yandex`
Linux binaries and multi-architecture container images at:

```text
ghcr.io/yniphe/lockbox-eso-provider:<version>
ghcr.io/yniphe/openbao-kms-yandex:<version>
```

The workflow can also release an existing tag through `workflow_dispatch`. A
tag containing a prerelease suffix, for example `v0.2.0-rc.1`, is published as
a GitHub prerelease.

## Installation

Copy the binary to every worker node, for example:

```text
/usr/local/libexec/kubelet-credential-providers/ycr-credential-provider
```

Copy [`examples/credential-provider.yaml`](examples/credential-provider.yaml)
to every worker node and start kubelet with:

```text
--image-credential-provider-bin-dir=/usr/local/libexec/kubelet-credential-providers
--image-credential-provider-config=/etc/kubernetes/credential-provider.yaml
```

Restart worker kubelets one node at a time. The executable name must match the
`providers[].name` value in the kubelet configuration.

## Kubernetes identity

Create a Kubernetes ServiceAccount with the Yandex Cloud service account ID:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: website
  namespace: asmblyr-website
  annotations:
    yandex.cloud/federated-yc-service-account-id: aje00000000000000000
```

Configure the Deployment to use it:

```yaml
spec:
  template:
    spec:
      serviceAccountName: website
      containers:
        - name: website
          image: cr.yandex/<registry-id>/website@sha256:<digest>
```

Grant nodes permission to request tokens for the configured audience. A narrow
example is included in [`examples/kubernetes.yaml`](examples/kubernetes.yaml).

## Yandex Cloud identity

Create a workload identity federation using the Kubernetes OIDC issuer and JWKS
URL. Add the same audience used by `serviceAccountTokenAudience` in the kubelet
configuration.

Create a federated credential whose external subject is exact:

```text
system:serviceaccount:<namespace>:<service-account-name>
```

Bind it to the annotated Yandex Cloud service account. Grant that account only
`container-registry.images.puller` on the repositories it needs.

## Configuration

| Flag | Environment | Default |
| --- | --- | --- |
| `--registry-host` | `YCR_REGISTRY_HOST` | `cr.yandex` |
| `--token-url` | `YC_TOKEN_URL` | `https://auth.yandex.cloud/oauth/token` |
| `--service-account-id` | `YC_SERVICE_ACCOUNT_ID` | ServiceAccount annotation |
| `--service-account-annotation` | `YC_SERVICE_ACCOUNT_ANNOTATION` | `yandex.cloud/federated-yc-service-account-id` |
| `--timeout` | - | `10s` |
| `--cache-safety-margin` | - | `5m` |

Setting `--service-account-id` gives every matching workload the same Yandex
Cloud identity. Prefer the annotation for namespace and workload isolation.

## Security notes

- The provider is installed on the node and runs as part of kubelet's trusted
  execution path.
- Never pass tokens in command-line arguments or environment variables.
- Do not log stdin, form bodies, or provider responses.
- Pin release checksums when distributing the binary through configuration
  management.
- Scope every Yandex federated credential to one exact Kubernetes
  ServiceAccount subject.
- Use `cacheType: ServiceAccount`; the returned IAM token is not the input
  Kubernetes token and can be safely cached per ServiceAccount until shortly
  before expiry.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and trust boundaries.

## Lockbox provider for External Secrets Operator

`lockbox-eso-provider` is a small HTTP service intended to run as a sidecar in
the External Secrets Operator pod. It:

1. reads a projected Kubernetes ServiceAccount token from a file;
2. exchanges it for a short-lived Yandex IAM token;
3. requests one explicitly allowed text property from Yandex Lockbox;
4. returns the value to ESO's generic webhook provider.

The default listener is `127.0.0.1:8081`. Keep it on loopback so secret values
never traverse the pod network. The provider refuses to start without an exact
Lockbox secret ID allowlist.

Example Helm values, a namespace-scoped `SecretStore`, and an `ExternalSecret`
are in [`examples/lockbox-eso-provider`](examples/lockbox-eso-provider/README.md).

Run the provider locally only with a projected token and a least-privilege
Yandex Cloud service account:

```text
lockbox-eso-provider \
  --service-account-id=<YANDEX_SERVICE_ACCOUNT_ID> \
  --allowed-secret-ids=<LOCKBOX_SECRET_ID>
```

Configuration:

| Flag | Environment | Default |
| --- | --- | --- |
| `--listen-address` | `LISTEN_ADDRESS` | `127.0.0.1:8081` |
| `--token-url` | `YC_TOKEN_URL` | `https://auth.yandex.cloud/oauth/token` |
| `--lockbox-api-url` | `YC_LOCKBOX_API_URL` | `https://payload.lockbox.api.cloud.yandex.net` |
| `--service-account-id` | `YC_SERVICE_ACCOUNT_ID` | required |
| `--service-account-token-file` | `YC_SERVICE_ACCOUNT_TOKEN_FILE` | `/var/run/secrets/yandex.cloud/token` |
| `--allowed-secret-ids` | `LOCKBOX_ALLOWED_SECRET_IDS` | required |
| `--timeout` | - | `10s` |
| `--cache-safety-margin` | - | `5m` |

## OpenBao external KMS plugin for Yandex Cloud KMS

`openbao-kms-yandex` implements the OpenBao external KMS plugin gRPC interface
(`go-kms-wrapping/plugin/v2`) for keyless Auto-Unseal with Yandex Cloud KMS. It:

1. reads a projected Kubernetes ServiceAccount token from a file;
2. exchanges it for a short-lived Yandex IAM token (cached in memory and
   refreshed before expiry);
3. envelope-encrypts OpenBao seal payloads locally with AES-256-GCM and wraps
   the data encryption key via Yandex Cloud KMS (`https://kms.yandex`).

Declare the plugin and seal in OpenBao v2.6+ / v2.7+:

```hcl
plugin_directory = "/openbao/plugins"

plugin "kms" "yandex-kms" {
  command = "openbao-kms-yandex"
}

seal "yandex-kms" {
  kms_key_id         = "<YANDEX_KMS_KEY_ID>"
  service_account_id = "<YANDEX_SERVICE_ACCOUNT_ID>"
  token_path         = "/var/run/secrets/yandex.cloud/token"
}
```

Configuration (`seal "yandex-kms"` attributes or `BAO_YANDEXKMS_*` /
`VAULT_YANDEXKMS_*` environment variables when allowed):

| Config attribute | Environment (`BAO_YANDEXKMS_*`) | Default |
| --- | --- | --- |
| `kms_key_id` | `BAO_YANDEXKMS_KEY_ID` | required |
| `service_account_id` | `BAO_YANDEXKMS_SERVICE_ACCOUNT_ID` | required |
| `token_path` | `BAO_YANDEXKMS_TOKEN_PATH` | `/var/run/secrets/yandex.cloud/token` |
| `kms_endpoint` | `BAO_YANDEXKMS_ENDPOINT` | `https://kms.yandex` |
| `iam_endpoint` | `BAO_YANDEXKMS_IAM_ENDPOINT` | `https://auth.yandex.cloud/oauth/token` |
| `timeout` | `BAO_YANDEXKMS_TIMEOUT` | `10s` |
| `cache_safety_margin` | `BAO_YANDEXKMS_CACHE_SAFETY_MARGIN` | `5m` |

The container image is built `FROM scratch` and supports
`-install-to=/plugins/openbao-kms-yandex` for shell-less Kubernetes init
containers. Example OpenBao Helm values are in
[`examples/openbao-kms-yandex`](examples/openbao-kms-yandex/README.md).

## Development

```bash
gofmt -w .
go test -race ./...
go vet ./...
```

## License

Apache-2.0
