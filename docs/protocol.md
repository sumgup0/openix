# Winix C545 Wire Protocol Reference

> Status: Living protocol reference updated as each layer is verified live against hardware (`C545`, `WFM60-SFP201`) and `com.winix.smartiot` `1.6.8` (`versionCode=82`, `Dart 3.11.5` AOT).

## 1. Cloud & Provisioning Endpoints

Discovered via public CT logs (`winix-iot.com`), live DNS/traffic captures, and `com.winix.smartiot` (`SocketIotBuilder`, `OpenApiService`, `MobileApiService`):

| Endpoint | Transport | Purpose |
| :--- | :--- | :--- |
| `aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com:8883` | TLS 1.2 MQTT | Stock destination only. Openix redirects this (`DP0200` `uri03` + `port`) to Home Assistant's local mTLS broker (default port `8894`). |
| `https://us.api.winix-iot.com/auth` | HTTPS (`:443`) | `DP0200` `uri02`. Two HTTPS exchanges observed in successful stock pairing; counts during failed registration differed. |
| `http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem` | Plain HTTP (`:80`) | Hardcoded `DP0200` `uri00` Root CA URL sent by `SocketIotBuilder::makeMsgDP0200` |
| `https://us.mobile.winix-iot.com/rootCA` | HTTPS (`:443`, public) | Called at app startup (`SplashViewModel` -> `rootCaEntityStateNotifierProvider`, cached as `api_root_ca`); **not** passed into `DP0200`. Returns JSON `body.caUrl[]` (`http://winix-iot-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem`, 1,188 B PEM over plain HTTP). |
| `https://us.api.winix-iot.com/auth/register/pairing/` | HTTPS (`:443`, `POST`) | Called immediately after `DP0401` once the phone leaves `WINIX SMART` (`ConnectApiNotifier::_registerPairing` -> `OpenApiService::registerPairing`). Body is JSON `{"macAddr", "deviceGroup", "modelId", "email"}` wrapped with `ApiService::reqPost` (`application/octet-stream`, AES-CBC via `Pdu`). Sends **no `accessToken` or `Authorization` header**. |
| `https://us.mobile.winix-iot.com/registerDevice` | HTTPS (`:443`, `POST`) | Called after `registerPairing` (`ConnectApiNotifier::_registerDevice` -> `MobileApiService::registerDevice`) to bind the device to the user's Winix Smart account. Body is JSON `{"accessToken", "uuid", "modelId", "mac", "mcuVer", "wifiVer", "regCountry", "modelGroupId", "timezoneId"}` via `ApiService::reqPost`. |
| `https://us.api.winix-iot.com/common/fota/install/` | HTTPS (`:443`, `POST`) | Cloud-only firmware update trigger (`OpenApiService::reqFwUpdate`). Body is JSON `{"deviceId", "mcu", "ver", "deviceGroup"}` via `ApiService::reqPost`. No local SoftAP or LAN firmware upload exists in the app. |
| `https://us.api.winix-iot.com/common/*` | HTTPS (`:443`) | Cloud REST control (`/control/devices/{id}/{uid}/{attr}:{val}`), status (`/event/sttus/devices/{id}`), connection status (`/event/connsttus/devices/{id}`) |
| `pool.ntp.org:123` | UDP NTPv4 | Clock sync before TLS; cold boot passed with the test unit's NTP routed to a local time server |
| `www.google.com` | UDP DNS `:53` | Periodic ~60–76 s connectivity probe |

## 2. TLS 1.2 Handshake Profile (`WFM60-SFP201`)

Captured directly from `192.168.4.20` (`C545`):

- **Record/Client Version:** TLS 1.2 (`0x0303`)
- **Verified SNIs:**
  - `aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com` on `:8883`
  - `us.api.winix-iot.com` on `:443` (during provisioning)
- **Cipher Suites Offered (mbedTLS, RSA key exchange only — no ECDHE):**
  - `0xc09d` (`TLS_RSA_WITH_AES_256_CCM`)
  - `0x003d` (`TLS_RSA_WITH_AES_256_CBC_SHA256`)
  - `0x0035` (`TLS_RSA_WITH_AES_256_CBC_SHA`)
  - `0xc0a1` (`TLS_RSA_WITH_AES_256_CCM_8`)
  - `0xc09c` (`TLS_RSA_WITH_AES_128_CCM`)
  - `0x003c` (`TLS_RSA_WITH_AES_128_CBC_SHA256`)
  - `0x002f` (`TLS_RSA_WITH_AES_128_CBC_SHA`)
  - `0xc0a0` (`TLS_RSA_WITH_AES_128_CCM_8`)
- **Certificate verification (2026-12-14):**
  - Both `/auth` and MQTT rejected the private test chain with `TLSV1_ALERT_UNKNOWN_CA`. The [published MQTT root matches Amazon Root CA 1](research.md#what-the-certificate-evidence-means). Neither the full device trust store nor a restriction to Winix keys has been demonstrated.
  - Both `1883` and `8883` elicited TLS 1.2. With the custom IP on `1883`, the client sent that IP as its server name (SNI). On `8883` it accepted the owner’s Amazon RSA 2048 S07 chain for the configured DNS name and negotiated `AES128-SHA256`. This does not establish which hostname checks the firmware enforces.
  - No fetch of `uri00` was observed during pairing, TLS retries or cold boot. Storage location, refresh conditions and behavior on a factory-new unit are unknown.
  - The [offline check](../tools/check_broker_tls.py) uses `AES128-SHA256` and `AES256-SHA256` (OpenSSL names for `0x003c` and `0x003d`). These require static RSA key exchange and a certificate permitting key encipherment. Modern ECDHE-only listeners will not negotiate these suites. Isolate this legacy profile from shared services.
  - The [owner's ACME certificate](research.md#closed-case-test-plan) passed separate offline TLS 1.2 handshakes with `AES128-SHA256` and `AES256-SHA256`, trusting only Amazon Root CA 1. A mismatched DNS name failed. These checks use OpenSSL as the client, **not** the C545.
  - Plain-HTTP `uri02` (`http://.../auth`) executes Request #1 (`GET {uri02}/register/token/{MAC_UPPER}`, returning `{"headers":{"resultCode":"S100","resultMessage":"token is generated"},"body":{"token":"<10-char>"},"statusCode":200}`) using WFM60's plain-HTTP client (`User-Agent: Mozilla/4.0 (compatible; MSIE 5.01; Windows NT 5.0)`, `Accept-Language: ko-KR`), but does not proceed to Request #2.
  - **Local HTTPS `uri02` & full `/auth` exchange verified (2026-12-14, spare C545 `aa:bb:cc:44:55:66`, `wifi_ver: 7596`):**
    - Setting `uri02 = https://openix.example.com/auth` with an Amazon Root CA 1 RSA-2048 server cert completed TLS 1.2 (`AES128-SHA256`, `SNI=openix.example.com`).
    - **Request #1:** `GET {uri02}/register/token/{MAC_UPPER}`. Without an active pairing record on Winix's cloud, Winix returns `{"headers":{"resultCode":"F100","resultMessage":"valid pairing info not found"},"body":{},"statusCode":200}`. With an active pairing record (created via `POST https://us.api.winix-iot.com/auth/register/pairing/` with **uppercase** `macAddr`, `deviceGroup: "001"`, `modelId: "C545"`, and even a placeholder `email` — zero Winix login/token!), Winix returns `{"headers":{"resultCode":"S100","resultMessage":"token is generated"},"body":{"token":"<10-char>"},"statusCode":200}`.
    - **Request #2:** `GET {uri02}/register/auth/{MAC_UPPER}/{TOKEN}` (`Cache-Control: no-cache`, `Connection: Close`). Real Winix response (`3,073 B` JSON): `{"headers":{"resultCode":"S100","resultMessage":"device Info generated"},"body":{"privateKey":"-----BEGIN RSA PRIVATE KEY-----\n...\n","deviceCert":"-----BEGIN CERTIFICATE-----\n...\n"},"statusCode":200}`. Contains **only** `privateKey` (PKCS#1 RSA-2048) and `deviceCert` (X.509 PEM) — **no `rootCa` field**.
    - **100% offline local `/auth` + strict local mTLS verified (Experiment 12):** serving Request #1 (`S100` + local token) and Request #2 (`S100` + locally minted 25-year `deviceCert` signed by `Openix Local Device CA` + PKCS#1 `privateKey`) on local `:443` with **zero Winix cloud calls** completed provisioning in a single SoftAP pass. The spare C545 immediately connected to `openix.example.com:8884` (`AES128-SHA256`), **passed strict mTLS (`rejectUnauthorized: true`)** against the local device CA (`clientCN=openix-c545-spare`, `issuerCN=Openix Local Device CA`), subscribed to `Winix/Control/Air01/C545/{deviceId}`, and published `A100`, `A210`, `A220`, `A230`, and `A240`.
    - **Critical implementation note (TLS handshake timeout):** with mTLS `requestCert: true`, RSA-2048 client signing on `WFM60-SFP201` takes ~14.5 s (a 12 s server timeout failed; 25 s succeeded on first try). Openix uses `ssl_handshake_timeout = 45 s` to accommodate multiple units reconnecting concurrently after power/HA restarts.
    - **AWS ACM Public ACME chain note:** AWS ACM Public ACME returns a 3-cert chain `[leaf, Amazon RSA 2048 S07, Amazon Root CA 1 (cross-signed by Starfield Services Root Certificate Authority - G2, SHA-256 87dcd4dc74640a322cd205552506d1be64f12596258096544986b4850bc72706)]`. Validators must accept both self-signed and Starfield cross-signed Amazon Root CA 1.
    - **Let's Encrypt rejected (Experiment 11):** an exact-name (`openix.example.com`) Let's Encrypt `classic` RSA-2048 cert (`YR2` -> `ISRG Root X1`, `Key Encipherment`) was rejected 2/2 times with `TLSV1_ALERT_UNKNOWN_CA` (alert 48). Amazon Root CA 1 is strictly required on stock firmware.

## 3. SoftAP Provisioning Protocol (`GEN2` / `SocketIot`, `DP0100`–`DP0400`)

Fully decoded from `SocketIotBuilder`, `SocketIotBuilderSupport`, `CryptoIotUtils`, `DeviceRegistrationManager`, `DeviceRegistrationSocketIotHelperImpl`, and `SocketIotNotifier` (verified in live `logcat` that C545 uses `DeviceRegistrationSocketIotHelperImpl`, not legacy):

- **Transport:** Plain TCP to **`192.168.43.1:47000`** (`0xb798`) while joined to the purifier's `WINIX SMART` Wi-Fi SoftAP.
- **Packet Framing (all integers are little-endian):**
  ```text
  [0..4]    uint32_le  dataLength   (= 16 + len(plaintext_body) on TX; remaining packet bytes on RX)
  [4..8]    4 bytes    magic        ("GEN2", 0x47 0x45 0x4e 0x32)
  [8..10]   2 bytes    dpType       (TX: 00 01 / 00 02 / 00 03 / 00 04; RX: 01 01 / 01 02 / 01 03 / 01 04)
  [10..20]  10 bytes   reserved     (all 0x00)
  [20..]    N bytes    body         (DP0100 plaintext; DP0200/DP0400 and all RX bodies AES-128-ECB + PKCS7)
  ```
- **Session Key Derivation (`CryptoIotUtils::getSecretKey`):**
  - Inputs: 4-byte `randomKey` (`r[0..3]`, generated by client and sent in `DP0100`) and 12-byte ASCII `deviceMac` (`m[0..11]`, SoftAP BSSID with `:` and `-` stripped, UTF-8 encoded).
  - 16-byte AES-128 key:
    ```text
    key = [ r0, m0, m2, m4,
            r1, m6, m8, m10,
            r2, m1, m3, m5,
            r3, m7, m9, m11 ]
    ```
  - Cipher: **AES-128-ECB** with **PKCS7** padding (`package:encrypt` `AES(Key(secKey), mode: AESMode.ecb)`).

### Message Sequence

1. **`DP0100` (`00 01`) -> `DP0101` (`01 01`) — Handshake:**
   - TX body (unencrypted, 5 bytes): `0x01` + `randomKey` (4 bytes).
   - RX body (decrypted, 81 bytes):
     - `[0:16]` `deviceName` (null-padded UTF-8)
     - `[16:48]` `modelName` (null-padded UTF-8)
     - `[48]` `lastStatus` (uint8)
     - `[49:65]` `mcuVer` (null-padded UTF-8)
     - `[65:81]` `wifiVer` (null-padded UTF-8)

2. **`DP0200` (`00 02`) -> `DP0201` (`01 02`) — Endpoints, Port & Region:**
   - TX plaintext body (before AES-128-ECB):
     - `uint16_le(4)` (`uriCnt`)
     - `uint16_le(len(uri00))` + `uri00` (UTF-8; stock app sends `"http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem"`)
     - `uint16_le(len(uri01))` + `uri01` (UTF-8; stock app sends `""`)
     - `uint16_le(len(uri02))` + `uri02` (UTF-8; stock app sends `"https://us.api.winix-iot.com/auth"`)
     - `uint16_le(len(uri03))` + `uri03` (UTF-8; stock app sends `"aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com"`)
     - `uint16_le(port)` (stock app sends `8883` / `0x22b3`)
     - `uint8(deviceRegion)` (`1` = US/TW, `2` = EU)
   - RX body (decrypted): `[0]` `retCode` (`0` = accepted).
   - **`uri02` may have a longer path, within limits** (C545, `wifi_ver: 7596`, 2026-12-21): with `https://<host>/auth/<segment>` the unit appends to the whole address and asks for `/auth/<segment>/register/token/{MAC_UPPER}`. Addresses of 47 and 63 characters worked. With 71 the unit stopped answering at `DP0200`; the lengths in between were not tried, so Openix stays at 63 or below. Request #2 keeps the segment too: a full re-pairing with a 16 character segment on port 8443 worked, and the unit connected to the broker about 15 s after it got the certificate (2026-12-22, one C545, `wifi_ver: 7596`, `mcu_ver: 1.3.0`). Other models and firmware versions were not tried.
   - A unit that gets only `404` from `/auth` asks 10 times, about 11.3 s apart, and then stops until its Wi-Fi button is held again.

3. **`DP0300` (`00 03`) -> `DP0301` (`01 03`) — Wi-Fi AP Scan:**
   - TX: header only (`dataLength = 16`, no body).
   - RX body (decrypted): `uint16_le(totalAps)` followed by `totalAps` entries (`uint16_le(idx)`, `uint16_le(ssidLen)`, `ssid`, `bssid[6]`, `int16_le(rssi)`, `uint16_le(channel)`, `uint8(secType)`), ending with `uint8(retCode)`.

4. **`DP0400` (`00 04`) -> `DP0401` (`01 04`) — Home Wi-Fi Credentials:**
   - TX plaintext body (before AES-128-ECB):
     - `uint16_le(len(ssid))` + `ssid` (UTF-8)
     - `uint16_le(len(password))` + `password` (UTF-8)
     - `bssid` (6 raw bytes of the target AP's BSSID)
   - RX body (decrypted): `[0]` `retCode` (`0` = accepted). This confirms receipt, not account registration or a working broker.
5. **Post-`DP0401` Cloud Pairing Confirmation (Official App Sequence):**
   - `DeviceRegistrationConnectViewModel::_startSocketCloseAndCheckNetwork` closes the SoftAP socket, disconnects `WINIX SMART`, calls Android `WifiNetworkBinder::unbindProcess` (`ConnectivityManager.bindProcessToNetwork(null)` via MethodChannel `com.winix.smartiot/wifi_binder`), waits for internet connectivity, and invokes `ConnectApiNotifier::register()`.
   - `ConnectApiNotifier::register()` executes `_registerPairing()` (`POST https://us.api.winix-iot.com/auth/register/pairing/`) first and `_registerDevice()` (`POST https://us.mobile.winix-iot.com/registerDevice`) second.
   - No `DP` packet types beyond `DP0100`–`DP0400` and no separate "change Wi-Fi" SoftAP protocol exist in `com.winix.smartiot` `1.6.8`. In [experiment 6](research.md#live-custom-pairing-experiments-2026-12-14), `softap_provision.py` omitted `registerPairing` and the C545 stalled retrying `us.api.winix-iot.com:443`.

## 4. MQTT Topics & Device Attribute Schema (C545)

### App-Side MQTT Topic Patterns (`IotTopics`)
- Connection presence: `users/{userId}/Winix/Conn/AwsEventsPresence/+/+`
- Device events: `users/{userId}/Winix/Event/+/+/+`

### Device Message Categories & Attribute Keys
On-wire observations across three Winix C545 units (`wifi_ver: 5595`, `7595`, `7596`; `mcu_ver: 1.3.0`). Attribute interpretations also reference [hfern/winix](https://github.com/hfern/winix); filter reset behavior (`A21`) was verified live against hardware (`7595`).

- **`A210`**: Full device state report (purifier -> broker)
- **`A211`**: Control command (broker -> purifier)
- **`A220`**: Sensor update (purifier -> broker; do not assume a fixed interval)
- **`A230`**: Expected error code report (purifier -> broker; not verified by provoking a fault)
- **`A240`**: Version information & filter lifetime (purifier -> broker)

| Key | Meaning | Values | Read / Write |
| :--- | :--- | :--- | :---: |
| `A02` | Power | `"0"` = Off, `"1"` = On | R/W |
| `A03` | Operating Mode | `"01"` = Auto, `"02"` = Manual | R/W |
| `A04` | Airflow / Fan Speed | `"01"` = Low, `"02"` = Medium, `"03"` = High, `"05"` = Turbo, `"06"` = Sleep | R/W |
| `A05` | Indicator (observed alongside `S07`; precise meaning unverified) | `"01"`, `"02"` observed | R |
| `A07` | PlasmaWave | `"0"` = Off, `"1"` = On | R/W |
| `A08` | Child Lock (C710 and supported models; verified live on `C710_US`) | `"0"` = Off, `"1"` = On | R/W |
| `A16` | Display Brightness (C710 and supported models; verified live on `C710_US`) | `"0"` = Off, `"30"` = Low, `"70"` = Medium, `"100"` = High | R/W |
| `A21` | Filter Operating Hours (verified read-only over `A211`: `"0"`, `"00"`, `"1"`, `"01"`, `"0000"` are ignored by MCU; physical 5 s pinhole press immediately pushes `A21="0"` in `A210`) | Integer string (hours) | R |
| `P01` | Filter Rated Lifetime | Integer string (hours, default ~6480 h / 9 mo) | R |
| `S03` | PM2.5 Air Quality Level (LED on C710; `A220` uses float strings like `"1.0"`) | `"01"` = Good, `"02"` = Fair, `"03"` = Poor, `"04"` = Very Poor | R |
| `S04` | Laser PM2.5 Concentration (C710) | Integer string (`µg/m³`) | R |
| `S07` | Air Quality Level (LED on C545) | `"01"` = Good, `"02"` = Fair, `"03"` = Poor | R |
| `S08` | Raw Air Quality / Gas Sensor (C545) | Integer string | R |
| `S14` | Ambient Light Sensor | Integer string | R |
| `S18` | Air Purification Index (C710) | Integer string (`%`, `0`–`100`) | R |

### Live Device-Side MQTT Topics & JSON Envelopes
The unit subscribed at QoS 1 to `Winix/Control/{deviceGroup}/C545/{deviceId}`. It sent `A100` on `Winix/Conn/{deviceGroup}/C545/{deviceId}` and `A210`, `A220`, `A230` and `A240` on `Winix/Event/{deviceGroup}/C545/{deviceId}`. Use the actual subscription and matching fields in memory; never log identifiers or full payloads.

**Device id:** `<12 hex MAC>_<10 characters>`. Pairing the same C545 again on 2026-12-21 changed the last part. It has the length and alphabet of the setup token from Request #1, so the firmware builds the id from that token. Confirmed on 2026-12-22: handed its old last part as the token, the same C545 came back with the same id twice, and with a new token it got a new id. Openix therefore hands a purifier that is being re-paired its old last part as the token again.

**After a refused pairing (C545, 2026-12-22):** answered `F100` to Request #1, the purifier asked 10 times, about 11.3 s apart, then stopped. It did not go back to its old broker connection in 92 minutes, nor after a power cycle. Going through setup mode again with a pairing that is allowed brought it back. When the pairing was allowed while it was still asking, its next request got the token and it connected 19 s after that window opened, without setup mode.

**Openix broker authorization:** the purifier's client certificate CN is `openix-<12 hex MAC>` (minted at local `/auth`). The broker binds a connection to the `deviceId` it subscribes to (or names in its first report) only if that MAC matches the one stored for the id and the certificate is the one recorded for it (SHA-384 fingerprint of the certificate, kept from its first connection), and creates a new id only for a certificate issued in the pairing window that is open now. Local `/auth` gives a certificate only to a MAC that is not paired yet, or to the one purifier the user chose to re-pair, and only to the first address that asks for that MAC; everyone else gets the `F100` reply above. One connection speaks for one `deviceId`; a refused subscription is answered with SUBACK `0x80` and the connection is closed. Device ids must match `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}` and be JSON strings.

**Verified command:** publish one non-retained QoS 1 JSON message to the control subscription. `header` contains the device’s `deviceId` and a new `sndDate` string (UTC `yyyyMMddHHmmssSSS`). `values` contains `apiNo: "A211"`, `apiGroup: "001"`, the device’s `deviceGroup`, `modelId: "C545"` and `attributes` with one key/value from the table, both strings. `A100` uses group `"000"`; do not use that for commands. See [custom_components/openix/protocol.py](../custom_components/openix/protocol.py) and [mqtt_server.py](../custom_components/openix/mqtt_server.py).

Confirm with a **new `A210`** (`values.attributes`) matching the requested setting. A physical press sends the same report; MQTT acknowledgement does not mean the motor changed. A server-only reconnect (e.g., Home Assistant restart while the purifier stays powered on) typically sends **only `A100`** (no immediate `A210`), so hubs should persist last known state across restarts. A cold boot after power loss sends the full set including **`A240`** (firmware + rated hours, boot-only) and **`A210`** with `A02="0"` and `A04="00"` (hardware defaults to OFF). Sleep produced Manual, `A04="06"`, PlasmaWave off. Leaving Sleep changed PlasmaWave too. Reconcile the entire report, not just the requested attribute. `S07` in `A220` uses a different representation than in `A210` (`"1.0"` vs `"01"`); Openix uses `A210` for state & AQI level and `A240` for `P01`/`V01`/`V02`.

**Auto runs at sleep speed in a dark room (seen live 2026-12-14).** With the ambient light reading at 2–4, a purifier set to Auto reports `A03="01"` together with `A04="06"`; with the lights on (about 220) it reports a normal speed. Mode, not speed, therefore decides what the user is shown: `A03="01"` is always Auto (fan preset `auto`, Sleep switch off), and only Manual plus `A04="06"` is Sleep mode. Power-outage restore follows the same rule.

**Same-value commands are echoed; ignored writes are not (verified live 2026-12-14, `wifi_ver: 7595`).** An `A211` whose value equals the purifier's current state (`A07="1"` with PlasmaWave already on, `A02="1"` while already on) still produces a full `A210`, 104 ms and 71 ms after the publish. Every accepted command can therefore be confirmed, and a missing `A210` is a real failure rather than a no-op. A write the MCU ignores (`A21`) produces no `A210` at all, so it cannot serve as a status request, and no status-request message is known. Between reports the purifier is silent for long stretches (54 minutes observed on an idle unit): after an `A100`-only reconnect the hub shows its saved state until the next `A210`, which any command or button press triggers. Because each step of a multi-step change (power on, Manual, speed) is answered by its own full `A210`, Openix holds those intermediate reports back and publishes one update per operation (`OpenixMqttServer._operation`).
