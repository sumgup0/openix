# Cryptography inventory

What Openix uses, where, why, and how it would be changed. Last checked against the code: 2026-12-21.

"Fixed by" says who decides. Where it is the purifier's firmware, Openix cannot do better without
custom firmware. Where it is Openix, the entry under [Accepted residuals](#accepted-residuals) says
why it is still so.

## In use

### Purifier and Home Assistant

| What | Algorithm | Where | Fixed by |
| :--- | :--- | :--- | :--- |
| TLS to the MQTT broker and `/auth` | TLS 1.2, static RSA key exchange, `AES128-SHA256` or `AES256-SHA256` (CBC) | `certs.py:build_ssl_context`, `const.py:C545_TLS_CIPHERS` | TLS version and key exchange: firmware, it offers no ECDHE ([protocol](docs/protocol.md)). Which of its ciphers: Openix (R3) |
| Broker certificate | RSA-2048, chain to Amazon Root CA 1 | key: `certs.py`; request: `acme.py:build_rsa_csr` | Firmware trusts only that root; Amazon issues the certificate |
| Purifier certificate and key | RSA-2048, signed with SHA-256, valid 25 years, key sent as PKCS#1 | `certs.py:mint_purifier_credentials` | Firmware needs an RSA key in PKCS#1; other key types were never tried |
| Openix Local Device CA | RSA-2048, SHA-256, valid 25 years | `certs.py:_generate_local_device_ca` | Openix (R2) |
| Which certificate a purifier may use | SHA-384 fingerprint of the certificate | `certs.py:certificate_fingerprint`, `issuance.py` | Openix |
| Which pairing helper a one-liner may run | SHA-384 of the helper file, shown in the command; the download itself skips the certificate check | `provisioning.py:helper_digests`, `pair_commands` | Openix. Not a secret: it ties the download to the page that showed the command |
| One-time token at `/auth` | 10 random characters from Python's `secrets`, valid 5 minutes; a purifier being re-paired gets those of its last pairing, which are part of its device id | `auth_server.py` | Length and format follow Winix's server |
| Key of a pairing window, part of the `/auth` address | 16 random letters and digits (about 95 bits) from Python's `secrets`; new for every window, only in memory; compared in constant time | `auth_server.py:new_window_key`, `_without_key` | Openix. Length: the firmware accepts about 63 characters for the whole address |
| Wi-Fi setup over the purifier's hotspot | AES-128-ECB, key derived from the MAC and 4 random bytes that are sent in the clear | `provisioning.py` (own AES code in the Python helper, .NET in the PowerShell one), `tools/softap_provision.py` | Firmware |

Two consequences worth knowing:

- **No forward secrecy.** Static RSA means that whoever records the traffic and later gets the broker's
  private key can read it. That includes the purifier's private key, which travels over `/auth` while
  it is being paired. Re-pairing replaces the purifier's key. The broker's is replaced with each
  automatic renewal, about every 30 days, which limits how much one leaked key opens (R4).
- **The hotspot encryption hides nothing from someone listening in.** Both inputs of the key can be
  observed, so somebody in radio range who captures the setup exchange can work out the home Wi-Fi
  password. It lasts a few seconds and there is no alternative in the stock firmware.

The token proves only that the same party made both requests. It does not show that the requester is
the purifier: in a window without a key, anybody on the network can ask for it. With one, the requester
must have been given the address by the helper. The key passes through the hotspot encryption described
above, so somebody recording that exchange in radio range can read it. What limits the rest is in the
[operations guide](docs/operations.md) under "Who gets a certificate" and "Pairing key".

### Home Assistant, the relay and Amazon

| What | Algorithm | Where | Fixed by |
| :--- | :--- | :--- | :--- |
| Identity of an installation at the relay | Ed25519; signs the time and the SHA-256 of the certificate request | `certs.py`, `acme.py`; checked in `relay/server.py` and `relay/worker/src/index.js` | Openix (R1) |
| Installation's hostname | first 12 (up to 61) hex digits of the SHA-256 of the Ed25519 public key | `acme.py:derive_relay_hostname`, both relays | Openix (R1) |
| ACME account key | ECDSA P-256 when Openix creates it; the client also accepts P-384 and RSA | `acme.py:generate_account_key` | Openix (R1) |
| ACME account binding (EAB) | HMAC-SHA-256 with a key from AWS | `acme.py` | AWS |
| Check of the issued chain | SHA-256 fingerprints of Amazon Root CA 1 (both forms) | `acme.py:validate_c545_chain`, Worker | Openix; identifies a public certificate, not a secret |
| HTTPS to the relay and to AWS | whatever Home Assistant's HTTP client negotiates | - | Home Assistant, Cloudflare, AWS |

## Keys at rest

`.storage/openix.certs` (file mode `0600`) holds, unencrypted like every Home Assistant secret: the
Local Device CA key, the broker key, the relay identity key and, if used, the ACME account key and the
access key of a private relay. EAB secrets are not stored. The file is part of Home Assistant backups. **Whoever has the CA key can sign a certificate for any purifier**, but
the broker still refuses it for a purifier that has a recorded fingerprint. A purifier's own private
key is never stored; it exists only while it is being sent.

`.storage/openix.device_states` holds the fingerprints, no secrets.

A relay keeps its own ACME account key: a file in the data directory of the Docker version, a secret of
the Worker. It never holds a user's private key.

## Accepted residuals

Preferred today would be ML-DSA-87 signatures, ML-KEM-1024 key exchange, and P-384 or RSA-3072 with
SHA-384 where that is not possible. Openix falls short here:

| # | What | Why it stays | Look again when |
| :--- | :--- | :--- | :--- |
| R0 | TLS 1.2 with static RSA-2048 to the purifier | Firmware. Keep purifiers on a network you trust, or on their own VLAN | custom firmware exists, or Winix updates theirs |
| R1 | Ed25519 for the relay, P-256 for ACME | Signatures only: breaking them later reveals nothing recorded today. The hostname is derived from the Ed25519 key, so changing it gives every relay user a new hostname and means re-pairing every purifier | the relay protocol changes for another reason, or a break of either curve becomes practical |
| R2 | RSA-2048 and SHA-256 for the Local Device CA | Only the broker checks this signature, so a stronger CA may well work, but the purifier has to accept the certificate it is given and that is untested. A new CA means re-pairing every purifier | somebody can try it on a spare purifier |
| R3 | The broker offers only the two CBC ciphers, AES-128 first | The firmware also offers AES-256-CCM, but only the CBC pair has been used with real purifiers | the next hands-on test: try AES-256-CCM, then AES-256 first |
| R4 | A leaked broker key opens the traffic recorded while it was in use | No forward secrecy (R0). Each automatic issue or renewal uses a new key, so that is about 30 days of traffic. Older keys remain in old Home Assistant backups, a replaced certificate stays valid until it expires (up to 45 days), and a manually supplied key is used for as long as the user keeps it | R0 changes. A real C545 accepted a new key on its first attempt (2026-12-22, one unit) |

## Changing an algorithm

- **Fingerprint:** each record carries its algorithm (`"alg": "sha384"`), and `issuance.py` accepts only
  the ones in its list. Add the new one there, accept both, and rewrite a record when its purifier next
  connects, which is the only moment the whole certificate is at hand.
- **Broker key:** every automatic issue or renewal creates a new RSA-2048 key and saves it together with
  its certificate, only after the chain was checked against that key (`certs.py:_generate_server_key`,
  `_async_commit`). A manually supplied certificate brings its own key, which the automatic modes never
  reuse. The chain has to end at Amazon Root CA 1. The relays and the ACME client expect no particular
  key. If AWS answers a new order with one already completed for an earlier key, the result is refused
  (`key_mismatch`) and the old pair stays in use. After any other failure (timeout, relay error,
  cancellation, a write that did not reach the disk) the new key is kept in memory, never stored or
  logged, and the next attempt uses it again, because the CA may have finalized the order for it; it is
  dropped on a successful save and on `key_mismatch` (`_async_new_server_key`). A save counts only
  once the storage file read back holds the new pair, because Home Assistant's `Store` logs write
  errors instead of raising them (`_async_verify_saved`); the file is written with `atomic_writes`
  (fsync before the rename). The pairing listener reloads the new certificate with the broker.
- **Local Device CA:** let the broker trust the old and the new CA together, re-pair the purifiers one by
  one, then drop the old one. The code holds a single CA today, so that has to be built first.
- **Relay identity:** the relay needs to accept both kinds of key first. The request has no algorithm
  field; add one.
- **Not versioned:** keys in `.storage/openix.certs` have no algorithm field. Their PEM form names the
  type, and the loading code accepts only the type it expects.
