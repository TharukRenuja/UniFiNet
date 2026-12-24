# TLS test fixtures

**Test use only.** The bundled server private keys are public fixtures. Keep both test CAs out of production and OS trust stores. Tests add roots only to their dedicated client configuration.

## Certificate chains

- The localhost chain verifies loopback TLS.
- The `other.fixture` chain exercises correct-name acceptance and localhost name rejection for FTPS.

The CA signing keys were discarded. Replace the fixtures before certificate expiry.
