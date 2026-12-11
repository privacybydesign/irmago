# OpenID4VCI issuer

An OpenID4VCI credential issuer for mdocs, run with `yivi openid4vci-issuer --config config.json`.
It does not check anyone's identity itself: a requestor (such as go-passport-issuer) checks
the user, then orders the credential with the claim values. The issuer answers with an
offer, and the wallet fetches a batch of mdocs with the pre-authorized code grant.

1. The requestor sends `POST /openid4vci/order` with `Authorization: Bearer <order_token>`:

   ```json
   {"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true, "age_over_21": false}}
   ```

   Only claims in the configuration's `credential_metadata.claims` are allowed, the ones
   marked `mandatory` must be there, and values are booleans or strings. The answer is the
   offer for the wallet, valid for 10 minutes and once:

   ```json
   {"openid_credential_offer_uri": "openid-credential-offer://?credential_offer=…", "av_vci_uri": "av-vci://?credential_offer=…"}
   ```

2. The wallet redeems the offer at `/openid4vci/token`, gets a nonce at `/openid4vci/nonce`
   and sends up to `batch_size` key proofs to `/openid4vci/credential`. It gets one mdoc
   per key.

The metadata is at `/.well-known/openid-credential-issuer` and
`/.well-known/oauth-authorization-server`. Only the pre-authorized code grant is supported.

Codes, tokens and nonces are kept in memory, so run one instance.

## Config

The EU proof-of-age mdoc (AV spec 1.1.0: `age_over_18` always present, at most 90 days, a batch
of 30):

```json
{
  "issuer_url": "https://issuer.example",
  "listen_addr": ":8090",
  "batch_size": 30,
  "order_token": "a random secret of at least 32 characters, shared with the requestor",
  "document_signer": {
    "cert_path": "ds.pem",
    "key_path": "ds.key",
    "iaca_chain_paths": ["iaca.pem"]
  },
  "credential_configurations": {
    "proof_of_age": {
      "metadata": {
        "format": "mso_mdoc",
        "doctype": "eu.europa.ec.av.1",
        "cryptographic_binding_methods_supported": ["cose_key"],
        "credential_signing_alg_values_supported": [-7],
        "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
        "credential_metadata": {
          "claims": [
            {"path": ["eu.europa.ec.av.1", "age_over_18"], "mandatory": true},
            {"path": ["eu.europa.ec.av.1", "age_over_21"]}
          ]
        }
      },
      "validity_days": 90
    }
  }
}
```

The document signer key must be P-256 (ES256), and its certificate must have the mdoc
document signer extended key usage (`1.0.18013.5.1.2`). The IACA root in `iaca_chain_paths` is
only used to check the certificate at startup; the mdocs carry the document signer certificate
and any intermediate CA, not the root (ISO/IEC 18013-5 Annex B.1).

For `eu.europa.ec.av.1` the issuer holds to the AV spec: it refuses to start when
`validity_days` is over 90, when `batch_size` is under 2, when `age_over_18` is not a
mandatory claim, or when a claim is not an `age_over_NN` in namespace `eu.europa.ec.av.1`,
and it refuses an order whose values are not booleans. For every doctype it refuses to start,
and to sign, when mdocs would outlive the document signer certificate: renew that certificate
at least `validity_days` before it expires.
