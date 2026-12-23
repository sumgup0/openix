<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="custom_components/openix/brand/dark_logo@2x.png" />
    <source media="(prefers-color-scheme: light)" srcset="custom_components/openix/brand/logo@2x.png" />
    <img alt="Openix" src="custom_components/openix/brand/logo@2x.png" width="420" />
  </picture>
</p>

<h3 align="center">100% Local Home Assistant Integration for Winix Wi-Fi Air Purifiers</h3>

<p align="center">
  Control your Winix air purifiers locally over TLS 1.2 + mTLS — <strong>without opening the case, flashing firmware, using the Winix Smart app, or creating a Winix account.</strong>
</p>

---

## Supported Models

| Status | Models | Shape (Auto-selected in Card) | Features Auto-Discovered |
| :--- | :--- | :--- | :--- |
| **Verified live** | **Winix C545** (`WiFi 5595 / 7595 / 7596`) | Flat tower | Power, Auto, Sleep, 4 speeds, PlasmaWave, AQI (`S07`), Gas sensor (`S08`), Ambient light, Filter life |
| **Verified live** | **Winix C710** (`C710_US`, `WiFi 7596`) | Cylindrical tower | All C545 controls + **Laser PM2.5 (`S04`)**, **Air purification index (`S18`)**, **Display brightness (`A16`)**, **Child lock (`A08`)** |
| **Experimental** *(untested on hardware)* | **C610**, **T500**, **T800**, **T810**, **T1000**, **AM90**, **AM80**, **C909**, **5510 / 5520 / 5530** & other GEN2 `Air01` Wi-Fi units | Auto (`Flat` or `Cylinder`, selectable in card editor) | Dynamically creates entities for any reported Winix keys (`PM1.0`, `PM2.5`, `PM10`, `CO2`, `Fan RPM`, `Air purification index`, `Display brightness`, `Child lock`) |

> **Helping verify a new model:** Open **Settings → Devices & Services → Openix → Device → Download diagnostics** — Openix includes the redacted `model_id` and `seen_attributes` list so you can report any new model quirk in one paste.

---

## Highlights

- **Zero Winix Cloud & Zero Winix Account:** Pair fresh or existing Winix C545 purifiers directly to Home Assistant in one guided pass. Works completely offline on your LAN (even with internet blocked).
- **Zero External Dependencies:** Pure-Python in-process TLS 1.2 mTLS MQTT 3.1.1 broker and on-demand local `/auth` server (`requirements: []` in `manifest.json`).
- **Low-Latency Local Push & Outage Resilience:** Measured ~100 ms command-to-confirmation round-trip over local mTLS, instant state restoration across Home Assistant restarts (even on `A100`-only reconnects), offline-first broker startup, OS TCP keepalive dead-socket detection, and optional automatic power-outage resume.
- **No Flapping:** A change that needs several steps on the purifier (power on → Manual → High) reaches Home Assistant as **one** state update, and a purifier that drops off for a moment (Wi-Fi blip, certificate renewal, Home Assistant restart) keeps its last state for up to 90 seconds instead of flipping to `unavailable`. Dashboards and Apple Home tiles stay steady.
- **Multi-Unit Hub:** Run 1, 3, or more C545 purifiers on one Home Assistant hub — each authenticated with its own 25-year local mTLS client certificate. Openix remembers which certificate belongs to which purifier and refuses any other.
- **Three Flexible Certificate & Domain Options:**
  1. **Quick Setup (Zero AWS / Zero Domain):** Free automatic subdomain via the stateless Openix certificate relay (`https://openix.15ch.uk`). Your private key is generated and kept **strictly inside your Home Assistant** — it never leaves your network.
  2. **Your Own Domain (Automatic AWS ACM Public ACME):** Bring your own domain and free AWS ACM Public ACME endpoint. Openix mints and auto-renews certificates every 30 days inside Home Assistant.
  3. **Your Own Domain (Bring Your Own Certificate):** Supply your own Amazon Root CA 1 RSA-2048 certificate chain and key; Openix validates C545 compatibility offline.
- **Bundled Dashboard Card:** Auto-registered Winix C545 card with the unit's air quality light (blue / amber / red), airflow that speeds up with the fan, PlasmaWave shimmer, filter life, and instant taps. Compact on phones, follows your Home Assistant theme.
- **Apple Home Ready:** Each purifier can appear in HomeKit as a real air purifier (Auto/Manual, four speed stops, filter life) — see [Apple Home (HomeKit)](#apple-home-homekit).

---

## Supported Devices

| Device | Status |
| :--- | :--- |
| **Winix C545** (Wi-Fi module `WFM60-SFP201`, Wi-Fi firmware `5595`, `7595`, `7596`, MCU `1.3.0`) | Supported and verified on three units |
| Other Winix purifiers (5500-2, C535, T810, …) | Not supported. They use different models and settings and have not been tested; Openix only accepts devices that identify as `C545`. |

The purifier joins **2.4 GHz** Wi-Fi only. No hardware change is needed, and the purifier can be handed back to the Winix Smart app at any time (see [Operations Guide](docs/operations.md)).

### What you can do with it

- Control power, Auto, Sleep, the four fan speeds and PlasmaWave from dashboards, automations, voice assistants and Apple Home, with no cloud in between.
- Run the purifier harder when its own air quality reading gets worse, or quietly at night.
- Get told when the filter is due.
- Have purifiers come back on by themselves after a power cut.

---

## Why an Amazon Root CA 1 Certificate?

Stock Winix C545 (`WFM60-SFP201`) firmware hardcodes **Amazon Root CA 1** as its trusted TLS root and requires static RSA-2048 (`Key Encipherment`, TLS 1.2 `AES128-SHA256`). Let's Encrypt and self-signed server certificates are rejected by stock firmware (`TLSV1_ALERT_UNKNOWN_CA`).

Openix solves this cleanly:
- **Quick Setup** uses a tiny stateless CSR relay backed by AWS ACM Public ACME so you get a valid Amazon Root CA 1 certificate automatically with zero AWS account setup.
- Or use **Your Own Domain** with AWS ACM Public ACME (free public certs, $0/month) or your own certificate.
- Certificates auto-renew automatically 15 days before expiry with zero re-pairing.

---

## Installation (HACS)

1. Open **HACS** in Home Assistant → **Integrations** → `⋮` menu → **Custom repositories**.
2. Add `https://github.com/nphil/openix` with category **Integration**.
3. Click **Download** on **Openix**, then restart Home Assistant.
4. Go to **Settings → Devices & Services → Add Integration → Openix**.

---

## Initial Hub Setup (3 Minutes)

1. **Choose your Certificate & Domain mode:**
   - **Quick Setup (Recommended):** Click submit to automatically receive your unique `u-<id>.ox.15ch.uk` Amazon Root CA 1 certificate.
   - **Your Own Domain (AWS ACME):** Enter your hostname (e.g., `openix.yourdomain.com`), AWS ACM ACME directory URL, and one-time EAB credentials.
   - **Your Own Domain (Manual Cert):** Enter your hostname and paste your `fullchain.pem` and RSA-2048 private key.
2. **Add one local DNS record in your router** (UniFi, Pi-hole, AdGuard Home, pfSense, etc.):
   ```text
   <your-broker-hostname>  →  <your Home Assistant LAN IP>
   ```
   Openix automatically checks DNS right inside the wizard and confirms when it resolves!

### Setup fields

| Field | Shown for | What to enter |
| :--- | :--- | :--- |
| **Certificate & domain mode** | every setup | How Openix gets the certificate the purifiers require. Quick Setup needs nothing from you; the other two use a domain you own. |
| **Certificate relay URL** | Quick Setup | Keep the default unless you run your own relay. |
| **Relay access key** | Quick Setup | Optional. Only for a private relay whose operator set `OPENIX_ACCESS_KEY`; leave it empty for the public relay. It is stored in Home Assistant's config storage and redacted from diagnostics; on Reconfigure, leaving it empty removes it. |
| **Broker hostname** | your own domain | The full name the purifiers will connect to, for example `openix.yourdomain.com` (no `https://`, no port). |
| **AWS ACME directory URL** | AWS ACME | The ACME directory address AWS Certificate Manager shows for your account. |
| **EAB key ID / EAB HMAC key** | AWS ACME | The one-time External Account Binding values from AWS Certificate Manager. Needed only the first time; the HMAC key is not stored. |
| **Certificate chain / private key** | bring your own certificate | Your `fullchain.pem` and its RSA-2048 private key, pasted as text. The certificate must come from Amazon Root CA 1. |
| **Local MQTT port** | every setup | The port purifiers connect to after pairing. Keep the suggested free port (default `8894`). |
| **Pairing port** | every setup | The port that is open only while you pair a purifier. Keep `443` unless another app uses it. |
| **Continue without DNS** | DNS check | Tick it when the hostname only resolves on another network (an IoT VLAN), so Home Assistant cannot see it. |

### Changing settings later

- **Configure** (options): pair a new purifier; re-pair one you already have; change the pairing port; renew the hub certificate now; see the certificate's expiry.
- **Reconfigure** (⋮ menu on the Openix entry): change the certificate mode, the hostname or the MQTT port. Changing the hostname or the MQTT port means re-pairing every purifier (**Configure -> Re-pair a Purifier**), because each purifier stores both.

---

## Guided Purifier Pairing (No Winix App, Nothing to Install)

You need a **Mac, Windows or Linux computer with Wi-Fi** for about a minute per purifier. Nothing gets installed on it. (A phone cannot do this step: phone browsers are not allowed to talk to the purifier's setup Wi-Fi.)

1. In Home Assistant, go to **Settings → Devices & Services → Openix → Configure → Pair a New Winix C545 Purifier**. A waiting screen opens with one command for Mac / Linux and one for Windows, plus a link to a page with copy buttons and a live checklist.
2. Paste the command into a terminal on the computer **while it is still on your home Wi-Fi**. It downloads a small helper (plain Python on Mac / Linux, PowerShell on Windows) and waits for you. Copy the whole command: it ends with a key that is valid only while this pairing window is open, and without which Home Assistant gives out no certificate. The next pairing window has another key, so do not reuse an old command.
3. Hold the **Wi-Fi** button on the purifier for 3 seconds, even if its light already blinks, then join the Wi-Fi network whose name starts with **`WINIX SMART`** on the computer. The helper notices and carries on by itself.
4. Pick your home 2.4 GHz Wi-Fi (press Enter if it is the one offered) and type its password. The password goes straight from the computer to the purifier; Home Assistant never sees or stores it.
5. That's it. The computer hops back to your home Wi-Fi on its own, the helper tells you when the purifier has reached Home Assistant (usually 20–35 seconds), and the Home Assistant screen moves on by itself so you can **name the purifier and pick its room**. Then pair another one or finish.

**Pairing a purifier again** (it no longer connects, or you changed the hostname or the MQTT port): choose **Configure -> Re-pair a Purifier** instead, pick the purifier, and follow the same steps 2 to 4. It keeps its name, room and history. Openix keeps accepting its old pairing until it connects with the new one. **Pair a New** does not work for a purifier you already have: Openix refuses it and points you to **Re-pair a Purifier**. The purifier is offline from then on: choose **Re-pair a Purifier** right away, and it usually connects by itself. If its light still blinks after 2 minutes, run the helper again; neither waiting nor unplugging it helps then.

> **Plain http:** if you open Home Assistant over `http://` (its default on a home network), the pairing page shows a warning: the page, and the command it shows, then arrive over an unencrypted connection, so someone else on the same network could alter them before the helper runs and asks for your Wi-Fi password. The command checks the helper it downloads, but nothing checks the command itself. Pair only on a network you trust, or open Home Assistant by its `https://` address. The warning describes the risk; it does not remove it. Over `https://` with a certificate your browser warned about (self-signed, for example), that warning was the only check of the page and its command, which normally do not check the certificate themselves: the same advice applies.

Hidden network, or the list does not show yours? Choose `0) My network is not listed` and enter the name and the router's MAC address. The purifier only supports 2.4 GHz Wi-Fi.

> **Note on ports:** Openix automatically picks a free local mTLS MQTT port (default `8894`, well clear of Mosquitto's `1883`/`8883`/`8884`) and pre-checks both ports before setup finishes. During the temporary pairing window, Openix listens on TLS port `443` by default (configurable under **Configure → Pairing Port & Certificate Status**) and closes automatically once you finish pairing.

---

## Entities Created per Purifier

| Domain | Entity | Notes |
| :--- | :--- | :--- |
| `fan` | *(Purifier)* | Power, 4 speeds (`Low`, `Medium`, `High`, `Turbo` = 25 / 50 / 75 / 100 %), one preset (`Auto`). In Auto the percentage shows the speed the purifier picked; a fixed speed has no preset. |
| `switch` | **Sleep mode** | The purifier's quiet night mode (slowest fan, PlasmaWave off, lights dimmed). Turning it off returns to Auto; picking a speed or Auto also ends it. Kept separate from the fan so it only appears in Apple Home if you add it there. |
| `switch` | **PlasmaWave** | Toggle Winix PlasmaWave ionization |
| `switch` | **Sleep mode** | Quietest fan setting below Low–Turbo (kept as a switch for clean Apple HomeKit support) |
| `switch` | **Child lock** | Lock/unlock physical panel buttons (`A08`, C710 & supported models) |
| `switch` | **Restore after power outage** | Automatically resumes the purifier's previous mode/speed after a power outage cold boot (configuration, default on) |
| `select` | **Display brightness** | Panel LED brightness: `Off`, `Low` (30%), `Medium` (70%), `High` (100%) (`A16`, C710 & supported models) |
| `sensor` | **Air quality** | `Good`, `Fair`, `Poor`, `Very poor` (matches front/top LED indicator; `S07`/`S03`/`S05`/`S01`) |
| `sensor` | **PM2.5** | Laser PM2.5 reading in `µg/m³` (`S04`, C710 & supported models) |
| `sensor` | **PM1.0 / PM10 / CO2 / Fan RPM** | Auto-created only on models that report `S02` / `S06` / `S17` / `S15` |
| `sensor` | **Air purification index** | Overall indoor air cleanliness `%` (`S18`, C710 & supported models) |
| `sensor` | **Filter life** | Remaining HEPA filter lifetime (`%`) |
| `sensor` | **Air quality sensor** | Raw particle/odor sensor reading (`S08`, C545) |
| `sensor` | **Ambient light** | Raw ambient light sensor reading (`S14`, diagnostic) |
| `sensor` | **Filter hours** | Cumulative filter operating hours (`A21`, diagnostic) |
| `binary_sensor` | **Filter replacement** | Problem alert when operating hours reach rated lifetime |
| `binary_sensor` | **Connected** | Local mTLS session connectivity (diagnostic) |

---

## Actions

| Action | What it does | Fields |
| :--- | :--- | :--- |
| `openix.start_pairing` | Opens the temporary pairing window without the wizard (for scripted pairing). | `duration`: seconds to keep it open, 60 to 1800, default 600; `entity_id` (optional): the fan of a purifier you already have, to pair only that one again. Ask for the response (`response_variable`) to get `window_key`, which the helper needs as `--window-key` (Windows: `-WindowKey`); without it, the window has no key and any device on your network can ask for a certificate |
| `openix.stop_pairing` | Closes the pairing window at once. | none |
| `openix.renew_certificate` | Checks the hub certificate and renews it when due. | `force`: renew even if it is not due yet (default on) |
| `openix.send_attribute` | Advanced: sends one raw setting to a purifier, for testing. | `entity_id`: the purifier's fan entity; `attribute`: code such as `A02`; `value`: text such as `"1"` |

All four are for administrators only: a call from a non-admin user is refused, while automations and scripts can still use them. They open the pairing window, spend certificate rate limits, or write raw settings, which a household member's login should not be able to do.

Everyday control uses the standard `fan.*` and `switch.*` actions. An action fails with a clear message when the purifier is offline or does not confirm the change. Openix provides no triggers or conditions of its own; use the entities.

## How Data Is Updated

Nothing is polled. Each purifier holds one encrypted connection to Home Assistant and **pushes** a full report whenever something changes (a button press, a command, the air quality level, a filter-hour tick). A command is confirmed by such a report in about a tenth of a second.

When nothing changes, the purifier stays silent, sometimes for an hour. Home Assistant shows the last report, and the saved state after a restart. See [Known Limitations](#known-limitations).

---

## Winix C545 Dashboard Card

Openix automatically serves and registers `openix-card` in Lovelace storage mode — no manual resource setup needed!

Add it from the visual card picker (**Openix Air Purifier**) or in YAML:

```yaml
type: custom:openix-card
entity: fan.bedroom_air_purifier
name: Bedroom Purifier     # optional, defaults to the device name
finish: white              # "white" (C545) or "charcoal"
show_filter: true          # filter life row
show_plasmawave: true      # PlasmaWave switch row
```

- One row of modes: **Auto, Sleep, Low, Med, High, Turbo**. In Auto, a small dot marks the speed the purifier is running at.
- In a dark room the purifier's own light sensor drops Auto to its quietest (sleep) speed. That is still Auto: the card keeps **Auto** selected and says "Auto, sleep speed (room is dark)". The **Sleep** button and switch mean Sleep chosen by hand.
- Air quality, filter life (turns amber at 10 %, red with **Replace** when due) and the PlasmaWave switch sit next to the illustration.
- Tap the illustration for details: connection, sensor readings, filter hours, response time, firmware, and the **Turn back on after a power cut** switch.
- The card sizes itself to its content (`rows: auto` in section dashboards), so cards never overlap. If you set a fixed `rows` value for the card in an older dashboard, remove it.
- Finds the purifier's other entities by itself, also after you rename them.

---

## Apple Home (HomeKit)

Home Assistant's **HomeKit Bridge** can show each purifier as a real **Air Purifier** accessory instead of a fan: power, Auto / Manual, a speed slider with four stops (Low, Medium, High, Turbo), and filter life with a "change filter" alert.

The air purifier type and the filter links can only be set in YAML, so add a small dedicated bridge to `configuration.yaml`, restart Home Assistant, then add the bridge in the Home app with the pairing code shown under **Notifications**:

```yaml
homekit:
  - name: Air Purifiers
    port: 21090            # any free port
    mode: bridge
    filter:
      include_entities:
        - fan.bedroom_air_purifier
    entity_config:
      fan.bedroom_air_purifier:
        type: air_purifier
        linked_filter_change_indication_binary_sensor: binary_sensor.bedroom_air_purifier_filter_replacement
        linked_filter_life_level_sensor: sensor.bedroom_air_purifier_filter_life
```

Repeat the two entity blocks for every purifier. Good to know:

- Sleep mode is not part of the Apple Home accessory. If you want it there, add `switch.<purifier>_sleep_mode` to `include_entities`; it shows up as a separate switch.
- Apple Home has no named speeds: the slider snaps to 25 / 50 / 75 / 100 %, which are Low / Medium / High / Turbo.
- Air quality is not shown in Apple Home. HomeKit Bridge only accepts a PM2.5 particle reading, and the C545 reports Good / Fair / Poor from an odor sensor.
- A command from Apple Home is confirmed by the purifier in about a tenth of a second, and Openix reports each change once, so tiles do not flicker.

---

## Automation Examples

Run at full speed while the air is poor, then hand back to Auto:

```yaml
automation:
  - alias: Purifier turbo while air is poor
    triggers:
      - trigger: state
        entity_id: sensor.bedroom_air_purifier_air_quality
        to: poor
        for: "00:01:00"
    actions:
      - action: fan.set_percentage
        target:
          entity_id: fan.bedroom_air_purifier
        data:
          percentage: 100
      - wait_for_trigger:
          - trigger: state
            entity_id: sensor.bedroom_air_purifier_air_quality
            to: good
            for: "00:05:00"
        timeout: "02:00:00"
      - action: fan.set_preset_mode
        target:
          entity_id: fan.bedroom_air_purifier
        data:
          preset_mode: auto
    mode: restart
```

Quiet at night, and a reminder when the filter is due:

```yaml
automation:
  - alias: Purifier sleep mode at night
    triggers:
      - trigger: time
        at: "22:30:00"
    actions:
      - action: switch.turn_on
        target:
          entity_id: switch.bedroom_air_purifier_sleep_mode

  - alias: Purifier filter reminder
    triggers:
      - trigger: state
        entity_id: binary_sensor.bedroom_air_purifier_filter_replacement
        to: "on"
    actions:
      - action: notify.mobile_app_phone
        data:
          message: The bedroom purifier needs a new filter.
```

---

## Known Limitations

- **No particle (PM2.5) numbers.** The C545 has an odor sensor and reports Good / Fair / Poor plus a raw reading with no unit.
- **The filter counter can only be reset on the purifier** (hold the reset pinhole for 5 seconds). The purifier ignores a reset sent over Wi-Fi. Home Assistant sees the reset at once.
- **Home Assistant cannot ask the purifier for its state.** The purifier reports when something changes. If its buttons are used while it is disconnected, Home Assistant shows the previous state until the next change or command.
- **Pairing needs a computer with Wi-Fi** for about a minute per purifier, and your network must have a 2.4 GHz band.
- **A certificate from Amazon's certificate authority is required** by the purifier's firmware. Quick Setup gets one for you; renewing it every 30 days or so is the only time Openix uses the internet.
- **Your router must point the hub's hostname at Home Assistant** (one local DNS record), and Home Assistant needs a fixed address.
- **One Openix hub per Home Assistant.** All purifiers connect to it.
- **Apple Home shows no air quality** and no named speeds (see above).

## Troubleshooting

| Problem | What to do |
| :--- | :--- |
| A purifier shows **Offline** | Check its **Connected** sensor and that it has power and Wi-Fi. It reconnects by itself; entities stay on their last state for 90 seconds first. |
| "The purifier did not confirm the change" | Try again. If it repeats, the purifier's Wi-Fi signal is probably weak. |
| Pairing: the light keeps blinking | Keep the wizard open, run the command it shows now rather than an earlier one, and check that your router resolves the hub hostname to Home Assistant. |
| Setup: the DNS check fails | Add the local DNS record shown in the wizard on your router, Pi-hole or AdGuard Home, then retry. |
| Cards overlap or look old after an update | Remove a fixed `rows` value from the card, and refresh the browser or app. |
| Anything else | Download diagnostics (**Settings → Devices & Services → Openix → ⋮ → Download diagnostics**; private data is removed) and open an [issue](https://github.com/nphil/openix/issues). More in the [Operations Guide](docs/operations.md#5-troubleshooting). |

---

## Removing a Purifier or the Integration

**One purifier:** delete the device under **Settings → Devices & Services → Openix**. This also works while it is connected: Openix closes its connection. Once deleted, a purifier cannot re-add itself with its old certificate: to bring it back, pair it again (**Configure -> Pair a New Winix C545 Purifier**).

**The whole integration:**

1. To keep using a purifier with the Winix Smart app, add it there first (hold its Wi-Fi button and follow the app). A purifier keeps looking for your Home Assistant until it is paired elsewhere.
2. Go to **Settings → Devices & Services → Openix → ⋮ → Delete**.
3. Remove Openix in HACS and restart Home Assistant.
4. Remove the local DNS record you added on your router, and the `homekit:` lines if you added them.

Home Assistant keeps the hub's identity and the purifiers' saved state in `.storage/openix.certs` and `.storage/openix.device_states`. That is on purpose: adding Openix again brings the same purifiers back without pairing them again. Delete those two files if you want nothing left behind.

---

## Self-Hosting the Certificate Relay (Optional)

Want to run your own zero-AWS relay for family or friends on your own domain? Two self-contained, stateless options are included in [`relay/`](relay/):
- **Cloudflare Worker (`relay/worker/` — recommended):** Zero-dependency ES module running on Cloudflare's free tier (`$0/month`) with zero servers, zero open ports, and automatic custom-domain TLS (`wrangler.toml`).
- **Docker Container (`relay/Dockerfile`):** Lightweight Python `aiohttp` container if you prefer self-hosting behind your own reverse proxy.

In both deployments, each client's subdomain (`u-<sha256(pubkey)[:n]>.<base_domain>`, `n` = `OPENIX_INSTALL_ID_HEX_LEN`: 12 by default for compatibility; a new relay with no users yet can opt into 32 for a stronger binding, while changing it on a relay that has users forces them all to pair again) is cryptographically bound to its Ed25519 public key — no user database and no user private keys ever touch the relay.

---

## Documentation & Tests

- [Protocol Reference](docs/protocol.md) — Verified GEN2 SoftAP (`DP0100`–`DP0400`), local `/auth`, TLS 1.2, and MQTT (`A100`–`A240`/`A211`) wire formats
- [Public Integration & Firmware Assessment](docs/public-integration-and-firmware.md) — Architecture rationale, AWS ACM Public ACME notes, and custom firmware feasibility
- [Research Log](docs/research.md) — Hardware recon and verification experiments
- [Operations Guide](docs/operations.md) — Certificate lifecycle, troubleshooting, and recovery
- [Cryptography Inventory](CRYPTO.md) - What is encrypted and signed with what, and the known weak spots

Run the automated test suite locally:

```bash
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
uv run --python 3.14 --with-requirements requirements_test.txt pytest -q tests_ha
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
```

## License

MIT — see [LICENSE](LICENSE).
