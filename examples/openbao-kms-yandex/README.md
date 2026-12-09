# OpenBao Auto-Unseal with Yandex Cloud KMS Workload Identity

This example configures OpenBao (v2.6+ / v2.7+) to auto-unseal using the
external KMS plugin `openbao-kms-yandex` and Yandex Cloud Workload Identity
Federation.

## Yandex Cloud setup

1. Add `<YANDEX_WIF_AUDIENCE>` to the accepted audiences of the Kubernetes
   workload identity federation.
2. Create a dedicated Yandex Cloud service account for OpenBao auto-unseal.
3. Bind this exact external subject to the account:

   ```text
   system:serviceaccount:<OPENBAO_NAMESPACE>:openbao
   ```

4. Create a symmetric Yandex Cloud KMS key and grant that service account
   `kms.keys.encrypterDecrypter` on that specific key only.

## Kubernetes setup

1. Merge `helm-values.yaml` into the official OpenBao Helm chart values.
2. Replace every `<...>` placeholder and pin the immutable image digest of
   `ghcr.io/yniphe/openbao-kms-yandex`.
3. Because the plugin container is `FROM scratch`, the init container copies
   the binary into the shared `/openbao/plugins` volume using the built-in
   `-install-to` flag (no shell required).
4. OpenBao launches `openbao-kms-yandex` over gRPC (`plugin "kms" "yandex-kms"`),
   which exchanges the projected ServiceAccount JWT for a short-lived Yandex IAM
   token and wraps local AES-256-GCM envelope keys via Yandex KMS.
