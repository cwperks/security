#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd "$(dirname "$0")"
mkdir certificates
cd certificates
openssl req -new -x509 -newkey ML-DSA-65 -noenc -days 30 \
  -subj '/CN=OpenSearch PQ Demo CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' \
  -keyout pq-ca-key.pem -out pq-ca.pem
for node in node-a node-b; do
  openssl req -new -newkey ML-DSA-65 -noenc -subj "/C=de/L=test/O=node/OU=node/CN=$node" \
    -keyout "$node-key.pem" -out "$node.csr"
  cat > "$node.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=RID:1.2.3.4.5.5,DNS:$node,DNS:localhost,IP:127.0.0.1,IP:::1
EXT
  openssl x509 -req -in "$node.csr" -CA pq-ca.pem -CAkey pq-ca-key.pem -CAcreateserial -days 30 -extfile "$node.ext" -out "$node.pem"
  openssl pkcs12 -export -in "$node.pem" -inkey "$node-key.pem" -certfile pq-ca.pem -name node -passout pass:changeit -out "$node.p12"
  openssl verify -CAfile pq-ca.pem -purpose sslserver "$node.pem"
  openssl verify -CAfile pq-ca.pem -purpose sslclient "$node.pem"
done
openssl req -new -newkey ML-DSA-65 -noenc -subj '/C=de/L=test/O=client/OU=client/CN=kirk' -keyout admin-key.pem -out admin.csr
cat > admin.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,clientAuth
EXT
openssl x509 -req -in admin.csr -CA pq-ca.pem -CAkey pq-ca-key.pem -CAcreateserial -days 30 -extfile admin.ext -out admin.pem
openssl verify -CAfile pq-ca.pem -purpose sslclient admin.pem
docker run --rm --user 0 \
  --mount "type=bind,source=$PWD,target=/certificates" \
  --entrypoint /usr/share/opensearch/jdk/bin/keytool opensearchproject/opensearch:3.10.1 \
  -importcert -noprompt -storetype PKCS12 -storepass changeit -keystore /certificates/trust.p12 \
  -alias pq-demo-ca -file /certificates/pq-ca.pem

chmod a+r node-a.p12 node-b.p12 trust.p12
