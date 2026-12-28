# TLS and mTLS Configuration

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy supports inbound TLS termination (HTTPS), inbound client-certificate verification (mTLS), and outbound mTLS to upstream providers or enterprise API gateways.

## How It Works

### Inbound TLS (Server-Side)
To run the proxy over HTTPS, provide a server certificate and private key:
```bash
llm-shield-proxy --tls-cert-file /path/to/server.crt --tls-key-file /path/to/server.key
```
Set both. With only one of them the proxy does not start.

### Inbound Mutual TLS (mTLS)
To require clients to present a trusted certificate, provide a Certificate Authority (CA) bundle:
```bash
llm-shield-proxy \
  --tls-cert-file /path/to/server.crt \
  --tls-key-file /path/to/server.key \
  --client-ca-file /path/to/ca.pem
```
The CA bundle needs the certificate and the key as well. Without them the proxy does not start.

*Note: The certificate does not replace the client key. The client still sends its key with each request, as without mTLS, and a request with no valid key gets HTTP 401.*

### Outbound TLS (Client-Side)
The proxy verifies upstream provider certificates using system root CAs by default. For air-gapped networks or corporate intercepting proxies, you can supply a custom root CA:
```bash
llm-shield-proxy --ca-bundle-file /path/to/corporate-root-ca.pem
```

If the provider's certificate is refused, add its CA with `--ca-bundle-file`. Do not use
`--insecure-skip-verify` for that: it turns the check off, so requests and the provider key can go to any
server that answers in the provider's place. That option is only for a test on your own machine, with made-up
data and no real key.

### Outbound Mutual TLS (mTLS)
If your upstream API gateway requires the proxy to authenticate itself via mTLS, provide the proxy's client certificate and key via environment variables:
```bash
export OUTBOUND_CLIENT_CERT=/path/to/proxy-client.crt
export OUTBOUND_CLIENT_KEY=/path/to/proxy-client.key
llm-shield-proxy
```

## Practical Effect
These configurations encrypt traffic in transit and cryptographically verify the identities of clients and upstream servers. Client certificates come on top of the client keys, not in place of them.
