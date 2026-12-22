# Openix — Agent & Contributor Guide

## What This Project Is

**Openix** is a self-contained Home Assistant (HACS) integration and stateless certificate relay for 100% local, closed-case control of **Winix C545 and C710 (`C710_US`)** air purifiers (plus experimental auto-discovery support for other GEN2 `Air01` Winix Wi-Fi air purifiers) over TLS 1.2 + strict local mTLS — without opening the case, flashing firmware, using the Winix Smart app, or creating a Winix account.

## Repository Layout

| Path | Contents |
| :--- | :--- |
| `hacs.json` | HACS integration manifest (`homeassistant >= 2026.11.0`, the oldest release the test harness can install) |
| `custom_components/openix/` | Self-contained HA integration (`requirements: []`): hub, state persistence, reconnect grace & pairing window (`hub.py`), typed access to the loaded hub (`runtime.py`), MQTT 3.1.1 & C545 codec (`protocol.py`), in-process TLS 1.2 mTLS MQTT broker with per-purifier operations, OS TCP keepalive & power-outage cold-boot detection (`mqtt_server.py`), on-demand local HTTPS `/auth` (`auth_server.py`), certificate & Local Device CA manager (`certs.py`, `acme.py`), the record of which certificate belongs to which purifier (`issuance.py`), guided `/openix/pair`, `/openix/pair.py` & `/openix/pair.ps1` helpers (`provisioning.py`), setup, reconfigure and options flows incl. the self-advancing pairing wizard (`config_flow.py`), entities (`fan.py`, `switch.py`, `sensor.py`, `binary_sensor.py`), actions registered in `async_setup` (`__init__.py`, `services.yaml`), redacted diagnostics (`diagnostics.py`), repair issues (`issues.py`), all user-facing texts (`strings.json`, mirrored in `translations/en.json`), icons (`icons.json`), the quality-scale reference checklist (`quality_scale.yaml`), brand assets (`brand/`), and the Lovelace card (`www/openix-card.js`) |
| `relay/` | Stateless certificate relay for zero-AWS onboarding (`u-<sha256(pubkey)[:n]>.<base_domain>`, `n` = `OPENIX_INSTALL_ID_HEX_LEN`, 12 by default for compatibility, 32 opt-in for new deployments only; private keys never leave HA): zero-dependency Cloudflare Worker (`relay/worker/`) and Docker option (`relay/server.py`) |
| `tests/` | Fast suite with Home Assistant stubbed: codec, loopback TLS 1.2 + mTLS broker, per-purifier operations, certificates, relay, pairing helpers (`pytest`) |
| `tests_ha/` | Suite that runs the integration inside a real Home Assistant test instance (`pytest-homeassistant`, pinned in `requirements_test.txt`): entities, single-update operations, reconnect grace, restart, device removal, pairing wizard |
| `README.md` | Public overview, HACS install, 3 cert modes, pairing guide, and card docs |
| `CRYPTO.md` | Cryptography inventory: algorithm, place, who fixes it, accepted residuals, how to change it |
| `docs/protocol.md` | Verified GEN2 SoftAP (`DP0100`–`DP0400`), local `/auth`, TLS 1.2, and MQTT (`A100`–`A240`/`A211`) wire reference |
| `docs/public-integration-and-firmware.md` | Public onboarding architecture, AWS ACM Public ACME notes, and custom firmware feasibility |
| `docs/operations.md` | Operational notes, certificate renewal, troubleshooting, and recovery |
| `docs/research.md` | Hardware recon, live verification experiments, and prior art |
| `tools/` | Standalone CLI helpers (`softap_provision.py`, `check_broker_tls.py`, `enroll_broker.py`, `lan/`) |

## Verification Commands

```bash
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
uv run --python 3.14 --with-requirements requirements_test.txt pytest -q tests_ha
uv run --python 3.14 --with-requirements requirements_test.txt mypy custom_components/openix
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
node --check tools/lan/broker.mjs
```

`tests/` must keep passing without Home Assistant installed; anything that needs the real thing (`hub.py`, entities, `config_flow.py`, actions, diagnostics, repair issues) is tested in `tests_ha/`. `mypy.ini` carries the strict settings Home Assistant core uses; the check must stay clean.

## Quality Bar

Home Assistant's [Integration Quality Scale](https://developers.home-assistant.io/docs/core/integration-quality-scale/) is the reference (the scale itself is only awarded to core integrations). `custom_components/openix/quality_scale.yaml` records every rule as done or exempt with the reason; keep it true when behaviour changes. In practice: actions and every raised error are translated (`exceptions` in `strings.json`), every form field has a `data_description`, new entities get a translation key and an icon in `icons.json`, problems the user must act on become repair issues that clear themselves, and combined test coverage of both suites stays at 95 % or more (lowest today: `provisioning.py`, `switch.py`, `hub.py`).

## Release

Bump `version` in `custom_components/openix/manifest.json` and `CARD_VERSION` in `www/openix-card.js`, commit, tag `vX.Y.Z`, push the tag and publish a GitHub release with that tag (HACS installs from releases). The card URL is registered with `?v=<manifest version>`, so a version bump is what refreshes it in browsers.

## Rules & Hygiene

- **Never commit** proprietary APKs, extracted binaries, private keys/certs (`*.pem`, `*.key`), EAB secrets, user tokens, or private home MAC/IP/host details.
- Keep `README.md`, `AGENTS.md`, `docs/operations.md`, `docs/protocol.md`, `docs/research.md`, and `docs/public-integration-and-firmware.md` updated in the same change whenever verified behavior changes, and `CRYPTO.md` whenever an algorithm, key type, key size or key location does.
- Preserve strict mTLS (`CERT_REQUIRED` against `Openix Local Device CA`), OS TCP keepalive, and `ssl_handshake_timeout >= 45 s` (`WFM60-SFP201` takes ~14.5 s for RSA-2048 client signing; 45 s handles concurrent multi-unit reconnects).
- **Listener limits:** both TLS listeners accept plain TCP and hand every connection to `TlsGate` (`mqtt_server.py`), which refuses it before any TLS work or starts TLS on it. Do not go back to `start_server(ssl=...)`: asyncio then hides pending handshakes from the application. The caps (`BROKER_LIMITS`, `AUTH_LIMITS`) must keep fitting a whole household handshaking at once from one address (NAT, container bridge); an address that completed an mTLS handshake is exempt from the overall handshake cap, so strangers at other addresses cannot lock a known purifier out (one sharing its address still can, see `docs/operations.md`); a refusal never touches an existing connection and logs at most one line per `REFUSAL_LOG_INTERVAL_S`. Call `TlsGate.accept` synchronously from the `start_server` callback, or the ClientHello can be lost.
- **Broker identity binding:** a session binds only to the purifier its client certificate names (CN `openix-<12 hex MAC>` must match the stored `mac_hint`; an empty stored `mac_hint` is adopted on first use, never while that purifier has a live session), binds at most one device id, and creates an unknown device id only when `allow_new_device(mac)` allows it (in HA: a certificate issued for that MAC in the pairing window that is open now, so a removed purifier must be re-paired). Authorize before touching the device: a refused bind gets SUBACK `0x80`, closes only its own connection, and never disturbs the session that holds the id.
- **Certificate records:** `CertificateLedger` (`issuance.py`) records which certificate each purifier connects with; the hub saves it as `cert` in `openix.device_states` the moment it changes, not with the debounced state save. Certificates offered to a known purifier are saved as `next_certs` before the reply is sent and dropped only when that purifier sends something on its old certificate with no window open and `NEW_CERTIFICATE_GRACE_S` past (counted from the window closing or from startup): the sender may hold a copy of the old certificate while the purifier is still connecting with the new one. An open socket alone proves nothing. An unreadable record is kept as it is and never replaced by adoption. Keep `STATE_STORAGE_VERSION` at 1 (an older release cannot load a higher one); the version is `v` on each purifier's entry.
- **Certificate check:** `OpenixHub._certificate_refusal` runs in the broker after the identity check and must stay free of side effects; what a refusal causes belongs in `_on_certificate_refused`. The records must be loaded before the broker listens. A purifier refused while offline gets the repair issue "cannot connect", cleared when it connects; one refused while another session is connected gets "another device", which only re-pairing or removal clears, because the connected one may be the wrong one. A refused client keeps retrying: anything logged or stored per attempt must be bounded and must not depend on ids it makes up.
- **A pairing window has one purpose:** new purifiers, or one known purifier (`pair_again_id`). Switching purpose closes the open window first. A re-pair is finished only by a connection with a certificate from that window, never by the old one reconnecting.
- **A purifier's device id changes with the setup token:** it is the MAC plus the token of the last pairing (seen on a C545; that the token is the source is inferred). A re-pair must hand out the old token again (`OpenixHub._setup_token`), or the purifier comes back as an unknown id and is locked out. `FakePurifier` in `tests_ha/openix_harness.py` does the same; do not give it a fixed id. A purifier paired twice with an older version has two ids: use `_id_in_use`.
- **Who may have a certificate** is decided in `OpenixHub._issue_refusal`: never a MAC that is already paired, except in the window opened for it, and never a second address for the same MAC. The address is reserved when the token is accepted (`on_minting`), before key generation, and not earlier, or a junk request could lock a purifier out. `Refusal.stage` is read by the pairing helpers and the page: keep the ids in step. Requests can come from any device on the network, so they may be reported to the user but never change what a window is for: the wizard shows a refused paired purifier at once, with the window still open, and only once per window.
- **Removing a purifier** (`OpenixHub.async_forget_device`) works while it is connected. Clear what would let it back in first, then drop the record, then close the socket, so the ending session publishes nothing for a purifier that is gone.
- **Purifier-chosen strings are bounded.** The device id and the model id must each match a short ASCII pattern (`DEVICE_ID_RE`, `MODEL_ID_RE`) or the bind is refused, and `seen_attributes` keeps only attribute-shaped names with a cap on the ones the integration does not read (`note_seen_attribute`). Anything new that a purifier names and the integration stores, logs or shows needs the same treatment.
- Preserve persisted device state (`openix.device_states`) so `A100`-only reconnects after HA restarts stay online immediately, and preserve offline-first broker startup (never block startup on internet cert renewal when the active cert is still valid).
- Preserve PKCS#1 (`TraditionalOpenSSL`, `BEGIN RSA PRIVATE KEY`) format and compact JSON (<3.6 KB) in local `/auth` Request #2 responses.
- When updating `custom_components/openix/strings.json`, keep `custom_components/openix/translations/en.json` identical.
- **One update per user-level change.** Every command path goes through `OpenixMqttServer._operation` (serialized per purifier, intermediate `A210` echoes held back, one publish at the end) and every step must be confirmed by an `A210`; an unconfirmed step raises `OpenixCommandError` (shown as `HomeAssistantError`). Never skip a command because the saved state already matches: the purifier echoes same-value commands, and that echo is what corrects stale state.
- **No flapping.** Entities stay available through `RECONNECT_GRACE_S` after a link drop and after startup; only the **Connected** sensor follows the socket. Publish a disconnect before awaiting the socket close, and keep socket closes bounded (`SOCKET_CLOSE_TIMEOUT_S`).
- **Fan shape (HomeKit depends on it):** the only preset is `auto`; fixed speeds are the percentage (4 steps); Sleep is the separate **Sleep mode** switch and reports no percentage on the fan. Never add another fan preset: HomeKit Bridge turns every preset except `auto` into a switch inside the Apple Home accessory.
- **Actions are admin-only.** Register every action with `async_register_admin_service`: `start_pairing` opens the unauthenticated `/auth` window that hands device certificates to LAN hosts, `renew_certificate` spends ACME/relay rate limits, and `send_attribute` writes raw settings. Calls without a user (automations, scripts) must keep working.
- Build the new TLS context before stopping the listener on certificate reload, and keep the renewal loop restarting a broker that is down.
- The pairing helpers must stay pure ASCII, dependency-free (stock `python3`, Windows PowerShell 5.1), and must never read, store or transmit a saved Wi-Fi password; Home Assistant never receives the Wi-Fi password.
- `/openix/pair` and `/openix/pair/status` are unauthenticated: the status JSON returns only counts, stages, the last two octets of a purifier's MAC (`mac_tail`) and log lines passed through `redact_pairing_text` (MACs to the last two octets, IPs hidden), never device ids or full MACs; the page renders commands only for a safe `Host` (`is_safe_host`), keeps the URL single-quoted in both one-liners, and warns over plain http (a warning, not a MITM fix).
- The card is built once per config and patched in place (no `innerHTML` re-render on state changes), reports `rows: "auto"` so it sizes itself, uses only Home Assistant theme variables plus its one accent, and opens its details in a native `<dialog>` (the card is a size container, so `position: fixed` would be trapped inside it).
