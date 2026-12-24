"""The TLS context for a CA bundle the operator names (CA_BUNDLE_FILE)."""

import os
import ssl


def ca_bundle_context(path: str) -> ssl.SSLContext:
    """A verifying client context that trusts only `path`: a PEM file, or a folder of hashed names."""
    if os.path.isdir(path):
        return ssl.create_default_context(capath=path)
    return ssl.create_default_context(cafile=path)
