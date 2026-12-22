# Openix Operations Guide

This guide covers day-to-day operation, automatic certificate renewal, restart & power-outage recovery, troubleshooting, and rolling a purifier back to stock Winix Smart.

---

## 1. Current Architecture (Home Assistant Integration)

Openix runs completely inside Home Assistant (`custom_components/openix/`, `requirements: []`) with zero external broker or add-on dependencies:

```text
Winix C545(s)  ── TLS 1.2 + strict local mTLS (:8894) ──▶  Home Assistant (Openix Hub)
   ▲                                                           │
   └─ on-demand local HTTPS /auth (:443, pairing only) ────────┘
```

- **Local mTLS MQTT broker:** Listens on TCP port **`8894`** by default (auto-checked free port, well clear of Mosquitto's `1883`/`8883`/`8884`). Enforces TLS 1.2 (`AES128-SHA256:AES256-SHA256`), strict client certificate verification against Home Assistant's 25-year **`Openix Local Device CA`**, OS TCP keepalive (`30 s` idle / `10 s` × `3` probes + `15 s` `TCP_USER_TIMEOUT`), and a **`45 s`** TLS handshake timeout to handle multiple purifiers signing RSA-2048 concurrently (~14.5 s each on `WFM60-SFP201`).
- **Connection limits:** so that one device on the purifier network cannot exhaust Home Assistant, both listeners cap what may be open at once. A connection over a cap is closed immediately, before TLS starts, and existing connections are not touched. A slot is free again as soon as its connection or handshake ends.

  | Limit | MQTT broker | Pairing `/auth` |
  | :--- | :--- | :--- |
  | Unfinished TLS handshakes per source address | 16 | 8 |
  | Unfinished TLS handshakes overall | 32 | 16 |
  | Open connections per source address | 32 | 16 |
  | Open connections overall | 64 | 32 |

  The per-address values still fit a whole household whose purifiers all appear under one address (a masquerading router, a container bridge). The limits are not configurable. They bound how much is open at once, not how often a host may retry, and an address that has completed a handshake with a valid purifier certificate since Home Assistant started is exempt from the overall handshake cap of the broker, so strangers cannot keep a known purifier from reconnecting. Remaining gaps, both of which last for as long as the device keeps reconnecting (each idle connection times out after 45 s, but it can open another at once), so the remedy is to remove it from the network:
  - A device that uses several addresses can fill the overall caps for `/auth`, and on the broker for purifiers that have not connected since Openix started or that got a new address. Right after a restart that is all of them.
  - A device that reaches Openix under the same address as the purifiers (behind the same masquerading router or container bridge) can use up that address's share and keep them from reconnecting. The exemption does not help here, because the devices cannot be told apart before TLS. Routing the purifier network without masquerading avoids it.
- **Certificate-to-purifier binding:** every purifier certificate names one purifier (CN `openix-<12 hex MAC>`), and a connection may only speak for the purifier whose MAC Openix has stored for that device id (`mac_hint` in `.storage/openix.device_states`). One connection serves one purifier. The certificate must also be the very one recorded for that purifier, or one offered to it while it is being re-paired: earlier certificates for the same MAC stay cryptographically valid for 25 years, but are refused. A purifier id Openix does not know yet is accepted only with a certificate issued in the pairing window that is open right now (an open window alone is not enough), and only if no other purifier has that MAC. Anything else (another purifier's certificate, a certificate without a purifier MAC, a malformed id, a second id on the same connection) is refused: the subscription gets failure code `0x80`, the connection is closed, one `Refused purifier session` warning is logged (repeats go to the debug log until that certificate is accepted again), and the purifier that legitimately holds the id stays connected. A purifier saved before its MAC was recorded adopts the MAC of the first certificate it connects with, but only while it has no live connection.
- **On-demand pairing listener:** Local HTTPS `/auth` (`:443` by default) is **closed** during normal operation and opens only while the **Configure → Pair a New Winix C545 Purifier** wizard is on screen (or after `openix.start_pairing`, which like every Openix action only an administrator, an automation or a script can call). It closes when the wizard finishes or is dismissed, or when the 10-minute window runs out. A window opened with **Configure -> Re-pair a Purifier** (or with `entity_id` in the action) gives a certificate only to that purifier's MAC and adds no new purifier; every other request is answered `F100` and logged. It never extends a window that is already open: that one is closed first.
- **Who gets a certificate:** in a window for new purifiers, `/auth` answers `F100` to a MAC that is already paired, so nobody else on the network can fetch a certificate for a purifier you have. The wizard then shows which purifier asked and offers **Re-pair a Purifier**. The first address that gets a certificate for a MAC keeps that MAC until the window is reopened: it may ask again until the purifier has connected (its reply may have got lost), while any other address is refused and the repair issue **Two devices asked to be the same purifier** appears. Openix cannot tell which of the two is real. It also cannot see the difference when all devices reach it under one address (NAT, container bridge).
- **What this does not protect against:** a device on your network that asks for a new purifier's certificate before the purifier does gets it, and Openix then shows a false purifier while the real one fails to pair (the same goes for the one purifier being re-paired). Somebody who copied the certificate and key out of a purifier is that purifier until you re-pair it. Pair on a network you trust.
- **Updating from a version that did not record certificates:** nothing to do; each purifier's certificate is recorded when it reconnects. If somebody on your network could have fetched a certificate for one of your purifiers earlier, re-pair each purifier once: that replaces whatever was recorded. Going back to such a version drops the records, and they are made again after the next update.
- **Pairing page and status (`/openix/pair`, `/openix/pair/status`):** both need no Home Assistant login and answer only while the pairing window is open. The page builds its copy-paste commands from the address it was opened with, single-quotes the URL, and refuses (HTTP 400) a `Host` that is not a plain hostname, IPv4 or `[IPv6]` with an optional port. Opened over plain http it shows a warning that the commands download the helper unencrypted and could be altered by someone on the same network; that is a warning, not a protection. The status JSON carries only counts, stages, the last two octets of a purifier's MAC (so its helper can tell that Home Assistant refused it) and log lines in which purifier MACs are masked to their last two octets (`**:**:**:**:EE:FF`) and IP addresses are replaced; the Home Assistant wizard keeps the full detail.
- **Persistent state storage:** Openix persists certificates in `.storage/openix.certs` (private keys, file mode `0600`) and each purifier's last known operating state & power-outage preference in `.storage/openix.device_states`. State is written when something worth keeping changes (power, mode, speed, PlasmaWave, air quality level, filter hours, firmware), not on every raw sensor reading. The second file also records which certificate each purifier connects with (`cert`: a SHA-384 fingerprint, never the certificate or a key), written the moment it first connects. From then on that purifier is accepted only with this certificate. A purifier saved by a version that did not record certificates yet is accepted with the first one it connects with, and that one is recorded; the same happens if this file is lost. A record that cannot be read accepts none until the purifier is re-paired. While a purifier is being paired again, the certificates offered to it are listed as `next_certs`, saved before they are sent, so a restart in between does not matter. The first one it connects with becomes `cert`. If it instead sends something over its old connection after the window has closed, it never took a new one, and they are dropped.
- **One update per change:** a request such as "High" from Off + Auto needs three commands (power on, Manual, speed), each confirmed by its own full report in about 100 ms. Openix runs them as one operation per purifier and publishes the result once, so dashboards and Apple Home never show the in-between states. A step the purifier does not confirm within 4.5 s stops the operation and shows an error.
- **Zero Winix cloud dependency:** Daily control, telemetry, pairing, and reboots work 100% locally on your LAN. Only broker certificate renewal (every ~30 days) uses HTTPS outbound.

---

## 2. Certificate Lifecycle & Automatic Renewal

Stock Winix C545 firmware requires an **Amazon Root CA 1** RSA-2048 server certificate (`Key Encipherment`). AWS ACM Public ACME certificates are valid for **45 days**.

### How Renewal Works Automatically
1. Openix checks certificate health twice daily (`12 h` interval) and automatically renews **15 days before expiry** (~every 30 days) for both **Quick Setup (Relay)** and **Your Own Domain (AWS ACME)** modes.
2. When a new certificate is issued, Openix verifies the full chain offline (accepting both self-signed and Starfield G2 cross-signed Amazon Root CA 1 roots), saves it to `.storage/openix.certs`, builds the new TLS context, and only then restarts the local mTLS listener (`async_reload_tls()`). Purifiers reconnect on their own within ~15–35 seconds and their entities keep their state meanwhile (reconnect grace) — **zero re-pairing required**. If the restart fails, the old listener keeps running where possible and Openix retries every minute until the broker is back.
3. **Offline-first startup:** If Home Assistant boots during an internet outage while the active certificate is still valid, Openix starts the local broker immediately without waiting for internet and retries renewal in the background every **15 minutes** until internet returns.
4. **A new key each time:** every automatic issue or renewal creates a new RSA-2048 broker key and saves it together with its certificate, in one write, once the new certificate has been checked against it. If anything fails or is interrupted before that, the old key and certificate stay in use. The Local Device CA, the relay identity (and so the hostname) and the ACME account stay the same, so nothing has to be re-paired. The purifiers offer no forward secrecy, so this limits what a leaked broker key can open to the traffic recorded while that key was in use (about 30 days); see [CRYPTO.md](../CRYPTO.md), R4. Purifiers do not remember a particular key: a real C545 reconnected by itself on its first attempt, about 16 seconds after a renewal with a new key (tested 2026-12-22 on one unit, Wi-Fi firmware 7596). If a purifier stays offline after a renewal, try **Configure -> Re-pair a Purifier** and please report it.

### Manual Renewal & Switching Modes
- **If the broker key may have leaked** (for example through a Home Assistant backup): force a renewal, which replaces the key. Traffic recorded earlier stays readable to whoever has the old key, and that includes the private key of any purifier paired in that time, so re-pair those purifiers afterwards. A backup also holds the Local Device CA key, which a renewal does not replace.
- **Your own certificate (manual mode):** Openix never replaces the key you supplied; use a new one with each new certificate. Switching back to Quick Setup or AWS ACME creates a new key and does not use yours.
- **Force renewal now:** Go to **Settings → Devices & Services → Openix → Configure → Pairing Port & Certificate Status**, check **Renew broker certificate now**, and submit — or call the `openix.renew_certificate` action.
- **Switch domain / certificate mode or the MQTT port:** open the **⋮** menu of the Openix entry and choose **Reconfigure**. Changing the broker hostname or the MQTT port requires re-pairing purifiers, because each purifier stores both: choose **Configure -> Re-pair a Purifier** for each one.

---

## 3. Restarts, Power Outages & Network Blips

- **Home Assistant restarts:** When Home Assistant restarts while purifiers stay powered on, stock C545 firmware reconnects with `A100` only (without immediately re-sending `A210`). Openix restores each purifier's persisted state from `.storage/openix.device_states` the instant it reconnects so entities and cards come back online immediately instead of showing `unknown` / `Offline`.
- **Power outages (purifier cold boot):** Stock C545 hardware always powers back up **Off** (`A02="0"`, `A04="00"`) after losing power, and emits an `A240` version/lifetime packet only on cold boot.
  - Each purifier includes a **Restore after power outage** configuration switch (on by default).
  - When a purifier that was running before the outage cold-boots (`A240` + initial `A210` with `A02="0"`), Openix automatically powers it back on and restores its previous operating mode, fan speed, and PlasmaWave setting.
  - Turning a purifier off manually (via panel or Home Assistant) never triggers restoration, and disabling the per-purifier switch leaves the unit off after power loss.
- **Whole-home power outage (router + HA + purifiers):** Purifiers retry DHCP, NTP (`pool.ntp.org:123`), local DNS, and TLS `:8894` until your router and Home Assistant finish booting. For cold-boot survival during a simultaneous **internet** outage, redirect UDP `:123` (NTP) on your router to a local NTP server on your LAN.
- **Short drops (Wi-Fi blip, certificate renewal, Home Assistant restart):** the **Connected** sensor turns off at once, but the purifier's other entities keep their last state for up to **90 seconds** (`RECONNECT_GRACE_S`) and only then become `unavailable`. A reconnect inside that time is invisible to dashboards, automations and Apple Home. Commands sent during the gap fail with "The purifier is offline". After a Home Assistant restart the saved state is shown for the same 90 seconds while purifiers reconnect.
- **Silently unplugged / Wi-Fi gone:** OS TCP keepalive detects the dead socket within ~60 seconds; 90 seconds later the entities become `unavailable`. When the purifier returns, it reconnects cleanly without restarting Home Assistant.
- **What Home Assistant cannot know:** the purifier has no "tell me your state" message and stays silent while nothing changes. If someone presses its buttons while it is disconnected, Home Assistant shows the saved state until the next report. Any command or button press produces a full report and corrects it.

---

## 4. Operating the Stateless Certificate Relay (`relay/`)

If you self-host your own zero-AWS relay (default public relay: `https://openix.15ch.uk`, base domain `ox.15ch.uk`):

### Cloudflare Worker Deployment (`relay/worker/` — Recommended)
- Runs on Cloudflare's free tier (`$0/month`) with zero servers, zero open ports, and zero access to your home network.
- **Required Worker secrets** (uploaded via `wrangler secret put`, never committed):
  - `OPENIX_ACME_DIRECTORY` — your AWS ACM Public ACME directory URL (`PUBLIC`, `RSA_2048`, `Subdomains` enabled, `Wildcards` disabled)
  - `OPENIX_ACME_ACCOUNT_KEY_PEM` — PEM private key of your registered RSA-2048 ACME account
- **Health check:** `GET https://<relay-domain>/health` returns `{"ok": true, "acme_configured": true, ...}`.
- **Rate limits** (both relay implementations; a refused request returns HTTP 429):
  - `OPENIX_RATE_PER_IP_DAY` (default `25`) per client address. IPv6 clients are counted per `/64`, because one subscriber usually holds a whole `/64`; IPv4-mapped IPv6 counts as the IPv4 address. This bucket is charged before the request is verified, which bounds the signature/CSR work one caller can cause.
  - `OPENIX_RATE_PER_INSTALL_DAY` (default `5`) per installation key, checked only after the Ed25519 signature is verified, so nobody can use up another installation's allowance. Keys are free to generate, so this mainly stops a single installation looping.
  - `OPENIX_RATE_GLOBAL_DAY` (default `500`) for the whole relay: the ceiling that protects the operator's ACME account quota. Requests rejected for any other reason never count against it. `0` pauses all issuance (the same meaning `0` has for the other two limits); a value that is not a non-negative integer is a configuration error (HTTP 500 from the Worker, startup failure for the Docker relay).
  - Order of checks (identical in both relays): the in-memory per-IP throttle; then signature and CSR verification; then the per-install and global capacity checks, where a refused request (HTTP 429) reserves nothing; then the per-IP (shared), per-install and global allowances are reserved **before** the relay calls ACME, and are not refunded if issuance fails. That keeps concurrent requests from overshooting the caps and stops a failing upstream being hammered for free; the cost is that an upstream outage uses up to each installation's per-install daily count (renewal starts 15 days before expiry, so this delays rather than breaks renewals).
  - The relay logs a warning once per day when the global count reaches 80 % of the ceiling and once when it is hit (the Worker logs per isolate, best effort; see `wrangler tail`).
  - Worker counters live in memory per isolate, so the limits are per isolate and approximate, unless the optional `OPENIX_RATE_DO` Durable Object (class `OpenixRateCounter`) is bound (commented `[[durable_objects.bindings]]` and `[[migrations]]` stanzas in `wrangler.toml`). With it, one object holds per-UTC-day counters shared by all isolates, and the per-IP, per-install and global capacity checks and reservations are a single atomic step, so the limits are exact even under a concurrent burst. Requests that fail verification only ever touch the in-memory per-IP throttle and never reach the object; the in-memory per-IP throttle stays a cheap pre-filter, the object holds the authoritative per-IP daily count. If the object errors, the Worker fails closed: it logs one error, returns HTTP 503 `Relay is busy; try again later` and does not call ACME (there is no fallback to the in-memory counters, which would silently remove the hard global ceiling). Cloudflare Rate Limiting Rules in the dashboard remain a useful extra layer.
- **Upstream failures:** when the ACME exchange fails, callers get only HTTP 502 `Certificate issuance failed upstream; try again later (ref <16 hex>)`; the upstream error text (account and order detail) is logged with the same `ref` (`wrangler tail` for the Worker, container logs for Docker), which Home Assistant shows to the user so they can quote it. Errors about the caller's own request (HTTP 400) stay descriptive. The optional `OPENIX_ACCESS_KEY` gate compares keys in constant time. Both relays support it: when it is set, every request except `GET /health` must send the key in the `X-Openix-Key` header or gets HTTP 401 `{"error": "Unauthorized"}`, and Home Assistant sends that header when its relay access key option is set.
- **Private relay access key:** when the relay (Worker or Docker) sets `OPENIX_ACCESS_KEY`, enter the same value as the optional **Relay access key** in the Home Assistant Quick Setup (or Reconfigure) step; Home Assistant sends it as `X-Openix-Key` on every relay request, including automatic renewals. It is stored in Home Assistant's config storage and redacted from diagnostics. A missing or wrong key shows "The certificate relay requires an access key".
- **Subdomain binding:** Each client's hostname is `u-<sha256(ed25519_pubkey)[:n]>.<base_domain>` and it signs every CSR request; private keys never leave Home Assistant. `n` is `OPENIX_INSTALL_ID_HEX_LEN` (12 to 61 in both relays: `u-` plus 61 hex digits is the 63-character DNS label limit; the relays also refuse a length that, with `OPENIX_BASE_DOMAIN`, makes hostnames longer than 64 characters, because Home Assistant puts the hostname in its CSR Common Name and X.509 caps that at 64). Unset it means `12` (a 48-bit binding), which stays the default for compatibility and is what the public `ox.15ch.uk` relay and the shipped `wrangler.toml` / `docker-compose.yml` use. The longer binding is opt-in: a **new** deployment with no users yet should set `32` (commented line in both templates), because 48 bits are within reach of a GPU vanity-key search for a second key matching one victim's hostname. Changing it on a deployment that already has users changes every hostname and forces all of them to pair their purifiers again. An invalid value fails closed (HTTP 500 from the Worker, startup failure for the Docker relay). Home Assistant accepts any length in that range and still requires the label to be a prefix of its own key's digest when the relay reports its `base_domain`.
- **Cloudflare Free Universal SSL note:** Use a **1st-level** custom domain (e.g., `openix.example.com`) for the Worker HTTPS endpoint, as Cloudflare's free Universal SSL does not cover 2nd-level subdomains (`cert.ox.example.com`).

### Docker Option (`relay/Dockerfile`)
- Alternative Python `aiohttp` service (`relay/server.py`) if you prefer running behind your own TLS reverse proxy.
- **Data directory:** the container runs as uid `10001` and keeps its ACME account key in the bind-mounted `relay/data`. On a fresh Linux host Docker would create that directory owned by root, so create it first, from `relay/`: `mkdir -p data && sudo chown 10001:10001 data`, then `docker compose up -d`. If it is not writable the relay exits at startup with one log line naming the directory.
- **Client address for rate limiting:** the socket peer, unless the peer is listed in `OPENIX_TRUSTED_PROXIES` (comma-separated IPs and CIDR networks, default `127.0.0.1,::1`); then the rightmost `X-Forwarded-For` hop that is not itself a trusted proxy. A single-value header such as `CF-Connecting-IP` is used only if you name it in `OPENIX_CLIENT_IP_HEADER` (default empty) and the peer is trusted; set it only when the proxy in front is Cloudflare, since other proxies pass a client-set copy through. Any header value that is not an IP address falls back to the socket peer. The shipped `docker-compose.yml` trusts the Docker bridge range (`172.16.0.0/12`) because connections through its loopback-published port arrive from the bridge gateway, not `127.0.0.1`; your reverse proxy must append `X-Forwarded-For`.

---

## 5. Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| **DNS check fails in setup wizard** | Ensure your router / Pi-hole / AdGuard Home has an IPv4 A record `<broker-host> → <HA LAN IP>`. Openix queries your LAN gateway directly to bypass `hassio_dns`'s negative cache. If DNS is only set on an IoT VLAN, check the **split/VLAN DNS** box in the wizard. |
| **Port busy during setup (`8894` or `443`)** | Openix auto-picks a free MQTT port starting at `8894` (avoiding Mosquitto `8883`/`8884`). If port `443` is occupied by another HA add-on during pairing, stop it briefly or change the pairing port under **Configure → Pairing Port & Certificate Status**. |
| **Purifier Wi-Fi light keeps blinking after pairing** | Confirm your phone/laptop rejoined home Wi-Fi, the pairing window is still open (`Configure → Pair a New Winix C545 Purifier`), your router DNS resolves `<broker-host>` to HA from the purifier's Wi-Fi/VLAN, and firewall rules allow the purifier's VLAN to reach HA on `:443` (pairing) and `:8894` (MQTT). |
| **Check Filter red light won't clear from HA** | Confirmed read-only on stock C545 firmware (`A211` writes to `A21` are ignored). Press and hold the physical **Filter Reset** pinhole on the purifier for **5 seconds**; Home Assistant immediately receives `A21="0"` and updates filter life to `100%`. |
| **"The purifier did not confirm the change"** | The purifier received the command but sent no report within 4.5 s. Try again; if it repeats, check the purifier's Wi-Fi signal and the **Connected** sensor. |
| **A deleted purifier does not come back / `Refused purifier session ... unknown purifier` warnings** | A deleted purifier can no longer re-add itself with its old certificate, not even while a pairing window is open. While it is plugged in it keeps trying; only the first attempt logs that warning, later ones are logged at debug level. To bring it back, pair it again (**Configure -> Pair a New Winix C545 Purifier**) so it gets a fresh certificate in that window. If you meant to remove it for good, unplug it or pair it elsewhere so it stops retrying. |
| **Repair message "... cannot connect" / `Refused purifier session ... not the certificate recorded for this purifier`** | The purifier uses a certificate Openix has no record of, for example because an older backup was restored after it had been re-paired. Use **Configure -> Re-pair a Purifier**. |
| **Repair message "Another device tried to connect as ..."** | A second device used a different certificate for a purifier that is connected. If the purifier reacts to changes in Home Assistant, the right one is connected; the `Refused purifier session` line in the log has the other device's address. If it does not react, use **Configure -> Re-pair a Purifier**. |
| **`Refused purifier session ... belongs to another purifier` warnings** | A connection presented a valid Openix certificate for a different purifier than the device id it asked for. Openix kept the real purifier connected. Check which device on your network uses that certificate. |
| **`Refused N connection(s) since the last such message ... too many ...` warnings** | A device opened more connections or TLS handshakes than the listener allows (see Connection limits in section 1). The line appears at most once a minute and names the most recent source address. Check what that device is; purifiers already connected are not affected. |
| **Cards overlap in a sections dashboard** | A fixed `rows` value was saved for the card. Remove `rows` from the card's layout (or set it to `auto`); the card sets its own height. |
| **Card shows old UI after an update** | Clear browser cache or pull down to refresh the Home Assistant Companion App to load the latest `/openix_static/openix-card.js?v=...` bundle. |

### Returning a Purifier to Stock Winix Smart
1. Open the official **Winix Smart** app and run normal **Add Device** setup (hold the purifier's Wi-Fi button 3–5 seconds until blinking).
2. Winix Smart overwrites `DP0200` endpoints back to `us.api.winix-iot.com` / AWS IoT `:8883`. Unplugging alone does **not** reset endpoints — they persist across power cycles.
3. Once confirmed online in Winix Smart, remove the unused device from Home Assistant if desired.

---

## 6. Apple Home (HomeKit)

The purifiers are exposed through Home Assistant's HomeKit Bridge as **air purifier** accessories with a YAML-configured bridge (`type: air_purifier` plus the two filter links; example in the [README](../README.md#apple-home-homekit)). The fan entity is shaped for it: its only preset is `auto`, fixed speeds are the percentage (25 / 50 / 75 / 100 %, `percentage_step` 25), and Sleep is a separate **Sleep mode** switch entity (HomeKit Bridge turns every other preset into a switch inside the accessory, which is why Sleep is not a preset). HomeKit therefore shows power, Auto / Manual, a four-stop speed slider and filter life from the linked entities, and nothing else unless you add more entities to the bridge. Air quality is not exposed (HomeKit Bridge needs a PM2.5 value; the C545 has an odor sensor).

---

## 7. Tests

```bash
# Fast suite: protocol, broker, certificates, relay, pairing helpers (Home Assistant is stubbed)
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
# Inside a real Home Assistant test instance: entities, no-flapping, reconnect grace, restart, removal, pairing wizard
uv run --python 3.14 --with-requirements requirements_test.txt pytest -q tests_ha
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
```

---

## 8. Legacy Standalone CLI (`tools/lan/`)

The original single-unit Node.js prototype (`tools/lan/serve.py`, `tools/lan/broker.mjs`, `tools/lan/openix.py`) used during initial protocol verification has been superseded by the self-contained Home Assistant integration and is kept only as a minimal protocol reference.
