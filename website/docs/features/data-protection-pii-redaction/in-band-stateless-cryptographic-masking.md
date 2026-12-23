# In-Band Stateless Cryptographic Masking

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does

`STATELESS_CRYPTO` mode replaces detected sensitive values with an AES-256-GCM encrypted token rather than storing a plaintext mapping in a Redis database. The resulting token contains a random nonce, authenticated ciphertext, and a tag encoded in URL-safe Base64. It does not contain the encryption key.

This mode removes the need for an external Redis dependency for supported masking flows. However, it is important to note that ciphertext derived from protected data is still sent to the configured upstream LLM, and any party with access to the encryption key can recover the plaintext.

## How It Works (Request and Response Flow)

1. **Detection:** The engine identifies a configured sensitive value.
2. **Encryption:** The proxy encrypts the value using the configured 32-byte `SHIELD_ENCRYPTION_KEY` and emits an `[ENC_v2_...]` token in the request payload. The token is bound to the caller's virtual key and `X-Session-ID` through the AES-GCM associated data.
3. **Egress:** The transformed request is forwarded to the upstream LLM.
4. **Rehydration:** If the upstream model returns the intact token in its response, the proxy decrypts the token on the fly and replaces it with the original value before sending the response back to the client. Only a token minted for the same virtual key and session decrypts; another tenant's token (or one from another session) is left as is. The Envoy ext_proc service has no caller identity, so its tokens are bound to the stream that minted them.

*Note: Models are not guaranteed to echo tokens intact. A model might omit, split, or alter the token. Always test your specific model and prompt patterns before relying heavily on stateless rehydration.*

## Security Properties & Limitations

- **Authentication:** AES-GCM authenticates both the ciphertext and the associated data (the virtual key id and session). Modified or malformed tokens, and tokens presented by another key or session, fail decryption.
- **URLs in a reply:** A token inside a URL is not decrypted, unless it is an IP address and the whole host, or the caller sent that URL in the same request. So opening a link does not send the value to its server. The guard API keeps nothing between two calls in this mode, so there the caller's own URLs are not known. `ext_proc` does not apply the rule to a URL that goes on from one event of a stream to the next: use the HTTP proxy for streamed replies.
- **Token version:** `[ENC_v1_...]` tokens from earlier releases carried no binding and are no longer decrypted.
- **Key Management:** Security heavily depends on key entropy, nonce uniqueness, secure key rotation, and strict access controls. 
- **Rotation Risk:** The standard implementation uses a single active key. If you rotate the key, any older in-flight tokens (from delayed model responses) will fail to decrypt. Key rotation must be coordinated with request draining.
- **Compliance:** While removing Redis eliminates a datastore attack surface, it does not automatically establish compliance or eliminate data liability.

## Configuration

Generate a key, then set the masking mode to `STATELESS_CRYPTO` and the key:

```bash
export SHIELD_ENCRYPTION_KEY="$(python -c "import secrets; print(secrets.token_hex(32))")"
export SHIELD_DEFAULT_MASKING_MODE=STATELESS_CRYPTO
```

The key is 32 bytes, hex or Base64 encoded. The proxy refuses to start on a key that is one
byte repeated or an example published in this repository (up to 1.7.3, `.env.example`
shipped 64 zeros). The error names the generation command above. Set the new key on every
replica at once: tokens made with the old key stop decrypting.
`ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY`, which started the proxy on such a key in 1.8.0, was
removed in 1.9.0. If it is still set, the refusal says where to remove it; with a good key
the proxy starts and logs one warning naming it.

A key shorter than 32 bytes starts, with one error line at every start that gives the
generation command. `STATELESS_CRYPTO` refuses it at first use, as it always did, because it
is not 32 bytes.

*Note: Always load `SHIELD_ENCRYPTION_KEY` through a secure secret-management mechanism (e.g., AWS Secrets Manager, HashiCorp Vault). Do not commit it to source control.*

If you are running multiple proxy replicas, all instances must share the same key material to successfully decrypt tokens in a load-balanced environment.

## Related Implementation & Tests

- `llm_shield_proxy/engines/crypto_vault.py`
- `llm_shield_proxy/engines/stateless_mutation_engine/crypto.py`
- `tests/test_stateless_crypto.py`
- `tests/engines/stateless_mutation_engine/`
