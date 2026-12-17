# Post-quantum TLS demo

This local two-node demo uses pure ML-KEM-768 key exchange and ML-DSA-65 authentication for TLS 1.3. It generates a CA, per-node certificates, and an admin client certificate. The node SANs include the demo node OID and the admin certificate retains the default demo admin DN. The demo uses PKCS#12 for the node keys and trust anchor.

Use Docker Compose, OpenSSL 3.5 or later, and a Linux JDK for the container's architecture with TLS support for ML-KEM and ML-DSA. This example was tested on OpenJDK 28 early access build 27 for ARM64. Use a compatible build from [OpenJDK early access](https://jdk.java.net/28/). These certificates and passwords are for local testing.

## Start a fresh cluster

From this directory, generate the certificates and start the demo. The generator expects a fresh directory without a `certificates/` folder.

```shell
export OPENSEARCH_PQ_JDK_HOME=/absolute/path/to/extracted/linux/jdk-28
export OPENSEARCH_INITIAL_ADMIN_PASSWORD="Aa7!$(openssl rand -hex 22)"
bash generate-certificates.sh
docker compose up -d
```

Check the TLS connection and verify the demo CA and hostname:

```shell
openssl s_client -connect localhost:9200 -servername localhost \
  -verify_hostname localhost -verify_return_error -CAfile certificates/pq-ca.pem \
  -cert certificates/admin.pem -key certificates/admin-key.pem \
  -tls1_3 -groups MLKEM768 -sigalgs mldsa65 -brief </dev/null
```

Look for `MLKEM768` as the negotiated group and ML-DSA as the signature type. To verify that Security recognizes the client certificate as an admin, send an HTTP request over the same TLS configuration:

```shell
printf 'GET /_plugins/_security/whoami HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
  openssl s_client -connect localhost:9200 -servername localhost \
    -verify_hostname localhost -verify_return_error -CAfile certificates/pq-ca.pem \
    -cert certificates/admin.pem -key certificates/admin-key.pem \
    -tls1_3 -groups MLKEM768 -sigalgs mldsa65 -quiet
```

The response contains `"is_admin":true`. Use `docker compose down` to stop the demo. Docker Compose preserves the data volumes by default.

## Migrate an existing RSA demo

When migrating an existing cluster, keep the node identities, admin DN, and data directories. Coordinate client upgrades before requiring ML-DSA or pure ML-KEM.

1. Roll out the new JDK and a trust store containing the RSA and ML-DSA CAs to every node. Keep the RSA node certificates. On upgraded nodes, allow both `X25519MLKEM768` and `MLKEM768` so older nodes can still connect using the shared hybrid group.
2. Roll out the ML-DSA node certificates. Keep both CAs trusted until all nodes and clients that need to connect have switched. Confirm that the new admin certificate works before retiring the RSA admin certificate.
3. After all peers support pure ML-KEM and ML-DSA authentication, remove the RSA trust anchor and restrict the group and signature schemes to `MLKEM768` and `mldsa65`. Verify cluster membership and that data written before the migration is still readable.

A two-node demo can lose its cluster-manager quorum during a restart. The sequence describes certificate and protocol compatibility during migration.
