# M1 - hardware experiments (procedure)

Five experiments on a real C545 that decide the M2-M4 designs in `COURSE-CORRECT.md`.
No integration code changes. Everything here is reversible: the worst outcome is a
purifier that needs pairing again.

Written 2026-12-18 from reading the code and docs. No step has been run on hardware, so
expect to adjust details; where the outcome of a step is my prediction it says "expected".

## Ground rules

- Use ONE purifier (the "test unit") for everything. Leave the other paired and untouched
  as the control until the end.
- Never send update or firmware commands. Nothing below does.
- Do not put the Wi-Fi password on a command line; let the helper prompt for it.
- When you write results down, mask the MAC to its last two octets and leave out IP
  addresses and your hostname. The fork is public.
- Escape hatch at any point: pair the unit again normally, or hand it back to the Winix
  Smart app (`docs/operations.md`, "Returning a Purifier to Stock").

## Before you start

1. Home Assistant runs the fork's `main` (copy `custom_components/openix` into
   `/config/custom_components/` and restart; HACS would install the upstream release
   instead).
2. Hub set up, DNS record in place, both purifiers paired and controllable.
3. Note for each purifier: Wi-Fi firmware and MCU version (device page), last two MAC octets.
4. Have open in a browser tab: Settings > System > Logs. Every observation below is a log
   line starting `Openix /auth:` or `Refused purifier session`, or the live log on the
   `/openix/pair` page.
5. A Wi-Fi laptop with Python 3 and this repo checked out.

Placeholders used below: `HA` = the address you open Home Assistant with (for example
`http://homeassistant.local:8123`), `BROKER` = the hub's broker hostname (shown on the
pairing page as "Broker").

## Order

B0 baseline, then E1, E3, E2, E4, E5. E1 leaves the test unit unpaired; E3 pairs it again.
E2 unpairs it; its last step pairs it again.

---

## B0 - Baseline (control run)

Purpose: prove the normal path works today, and get timings to compare against.

1. Open Configure > Pair a New Winix C545 Purifier.
2. On the laptop, save the helper instead of running the one-liner, so the same file can be
   reused with flags:

   ```
   curl -fsSL HA/openix/pair.py -o openix_pair.py
   ```

3. Run `python openix_pair.py`, pair the test unit as usual, finish the name form.
4. Record: seconds from "credentials sent" to "connected"; the two `/auth` log lines
   (token, certificate); that a command from Home Assistant works.

If B0 fails, stop. Nothing else is interpretable.

---

## E1 - Does the purifier keep an extra path segment in the `/auth` URL?

Decides: whether pairing can carry a per-window secret (M2 layer 4).

How it works without code: the `/auth` server only answers two exact paths. Anything else
is logged as `Unexpected pairing path '<path>'` and gets a 404. So the log shows exactly
what the firmware asked for.

1. Open a pairing window. Put the test unit in pairing mode (hold Wi-Fi 3 s).
2. Run the saved helper with a 32-character segment added to the default address
   (the default is shown on the pairing page as "Setup address"):

   ```
   python openix_pair.py --auth-url "https://BROKER/auth/E1x7Kq2mZ9pL4vT8wR3nY6bC1dF5gH0j"
   ```

   If your pairing port is not 443 the default address has `:port` in it; keep that.
3. Complete the helper prompts. Its final check will time out after 90 s. Expected.
4. Read the log for the next 5 minutes and leave the window open.

| What the log shows | Meaning |
| :--- | :--- |
| `Unexpected pairing path '/auth/E1x7.../register/token/<MAC>'` | PASS. The firmware appends to the whole URL. Layer 4 is possible. |
| A normal token line and the unit pairs | FAIL. The firmware drops the extra segment. |
| `Unexpected pairing path` with something else | Record it exactly. |
| Nothing from the unit at all | FAIL or URL too long. Repeat once with an 8-character segment before concluding. |

Also record, whatever the result: how many times the unit asks and at what interval. That
is free data on its retry behaviour.

Limit of this experiment: only the first request is visible, because it gets a 404. Whether
the second request keeps the segment is confirmed in M2, when the server understands it.

5. Optional variant, only if the main run passed: repeat with
   `"https://BROKER/auth?k=E1x7Kq2m"`. The server ignores a query string, so if the unit
   pairs normally the firmware either dropped it or put it last. Low value; skip if short
   of time.

The unit is now unpaired and pointed at a dead address. Go straight to E3.

---

## E3 - Does pairing work with `/auth` on a port other than 443?

Decides: whether "port 443 must be free" can be removed as a setup requirement.

1. Configure > Pairing Port & Certificate Status: set the pairing port to `8443`. Submit.
2. Open a pairing window. Download the helper again (it has the new address baked in):

   ```
   curl -fsSL HA/openix/pair.py -o openix_pair_8443.py
   ```

3. Put the test unit in pairing mode, run `python openix_pair_8443.py`, pair normally.

| Result | Meaning |
| :--- | :--- |
| Pairs, commands work | PASS. Record the time against B0. |
| No `/auth` line at all | FAIL: firmware ignores the port. Set the port back to 443 and pair normally. |

4. If it passed, leave the port at 8443 for the remaining experiments (more evidence), or
   set it back; your choice. Either way the test unit ends this step paired.

---

## E2 - What does the purifier do when the broker refuses its certificate?

Decides: whether accepting only a recorded certificate fingerprint (M2 layer 2) can lock a
purifier out, and what the user would see if it did.

How it works without code: a deleted purifier's old certificate is already refused today
(`Refused purifier session ... unknown purifier`). M2 would refuse a non-matching
certificate the same way, so this is a faithful stand-in.

1. No pairing window open. Unplug the test unit. Wait for Connected to turn off.
2. Delete its device in Home Assistant. Plug it back in.
3. Watch the log for 30 minutes. Record the time of every `Refused purifier session` line.
   You are looking for: the retry interval, whether it grows, whether it ever stops.
4. Note what the unit's Wi-Fi light does. That is the only signal a user would get.
5. Now open a pairing window and do NOT touch the purifier. Watch the pairing log for the
   full 10 minutes.

| What you see in step 5 | Meaning |
| :--- | :--- |
| Only more `Refused` lines | The firmware never asks for a new certificate by itself. Pinning cannot be bypassed and cannot self-heal; a refused unit needs the Wi-Fi button. |
| A token and certificate line for the unit, then it connects | The firmware re-requests by itself after refusals. M2 must handle a re-request for a known MAC deliberately. |

6. Close the window. Unplug the unit for 30 s, plug in, wait 5 minutes, then open a window
   again for 10 minutes without touching it. Same table. This covers "after a power cycle".
7. Optional: with the window closed, make the unit lose Wi-Fi for 2 minutes (block it at the
   router or power-cycle the access point). Record whether the refusal pattern changes.
8. Restore: pair the test unit normally.

Limit: this refuses after the TLS handshake. A refusal during the handshake cannot be
produced without code and is not planned for M2.

---

## E4 - Does the purifier need the right time, and does it enforce certificate expiry?

Decides: what a dead relay really costs (the 45-day certificate), and what a fenced
purifier must be allowed to reach.

### E4a - Cold boot with no time source

1. Block the test unit's NTP only. Best: a router rule dropping UDP 123 from the unit's
   address. Do not block it for the whole network.
2. Unplug the unit for 60 s, plug in. Watch Connected for 15 minutes.

| Result | Meaning |
| :--- | :--- |
| Connects as usual | It does not need NTP at boot: either it ignores dates or keeps time some other way. E4b tells which. |
| Never connects; connects within a minute of removing the block | It needs time before TLS. A fenced purifier must reach NTP, and a home with no internet at boot needs a local time server. |

3. Remove the block. Confirm it reconnects.

### E4b - Cold boot with the clock 60 days ahead

A 45-day certificate looks expired to a purifier that believes it is 60 days later.

`fake_sntp.py` in this folder answers time requests with a shifted clock
(`python fake_sntp.py --self-test` checks it; it was verified against a client on
loopback only, never against a purifier).

1. Run it on a machine where UDP 123 is free and you have admin rights:

   ```
   python fake_sntp.py --offset-days 60
   ```

   On Windows the Windows Time service may hold port 123; a Linux machine or a Raspberry
   Pi is simpler.
2. Send ONLY the test unit's NTP there: a router rule redirecting UDP 123 from the unit's
   address to that machine. Do not do this with a DNS override for `pool.ntp.org` unless
   nothing else is possible: every device that uses that name would get the false date.
3. Unplug the unit for 60 s, plug in. The script must print a request from the unit; if it
   prints nothing, the redirect is not working and the run proves nothing.
4. Watch Connected for 15 minutes.

| Result (only valid if the script printed a request) | Meaning |
| :--- | :--- |
| Does not connect | The firmware enforces expiry. A relay outage longer than the renewal margin takes every Quick Setup purifier offline. Decision 2 in the memo is as serious as stated. |
| Connects | The firmware does not enforce expiry. An expired hub certificate keeps working, and the relay becomes a setup-time dependency only. Repeat once to be sure; this would change the plan. |

5. Remove the redirect, stop the script, power-cycle the unit, confirm it reconnects.

---

## E5 - Does a fenced purifier keep working?

Decides: whether "purifier isolated to one port" can be the documented normal setup (M4).
This is the experiment that speaks most directly to the jumping-off-point goal.

Needs the purifier on a network segment the router can filter (an IoT network or VLAN). On
a flat network the router cannot stop one device talking to another; in that case run only
the internet half (rules 1-2 and the deny for the internet) and record the rest as not
tested.

Moving the unit to another network means pairing it again on that network, and the broker
hostname must resolve there (tick "Continue without DNS" if Home Assistant cannot see it).

Rules for the test unit's address, in this order:

1. Allow DNS (port 53) to your resolver.
2. Allow NTP (UDP 123), unless E4a showed it is not needed.
3. Allow TCP to Home Assistant on the broker port (default 8894).
4. Deny and log everything else, internet and local.

Add the pairing port to rule 3 only while pairing.

Run for 48 hours, then check:

- Connected history: number of drops, longest gap. Compare with the control purifier over
  the same period.
- A command at the start, after 24 h, and at the end.
- Once during the run: restart Home Assistant. Once: unplug the unit for 60 s.
- The router's deny log: what did the unit try to reach? List destinations and ports. This
  shows what stock firmware contacts when left alone.

| Result | Meaning |
| :--- | :--- |
| No more drops than the control, recovers from both restarts | PASS. Publish these exact rules as the recommended setup. |
| Drops or fails to recover | Find which denied destination it wanted (the deny log) and decide whether allowing it is acceptable. |

---

## Second purifier

After all five are done on the test unit, repeat only E1 and E3 on the second purifier if
its Wi-Fi firmware version differs from the first. If the versions match, skip.

## Writing up

Add each as a numbered experiment in `docs/research.md` under "Live custom pairing
experiments", continuing after the highest existing number. For each: date, firmware
versions, what was done, the log lines seen (MAC masked, no addresses), result, and what it
decides. "Inconclusive" with the reason is an acceptable result.

## What each result unlocks

| Experiment | If PASS | If FAIL |
| :--- | :--- | :--- |
| E1 | M2 includes the per-window secret | M2 ships layers 1-3 only |
| E2 | Pinning ships on by default | Pinning ships with an explicit re-pair prompt, or M2 handles self re-requests |
| E3 | Pairing port becomes "any free port" | 443 stays a requirement |
| E4 | Relay is a setup-time dependency only | Relay outage is a fleet outage; decision 2 must be made before publishing |
| E5 | M4 goes ahead | M4 documents the internet block only |
