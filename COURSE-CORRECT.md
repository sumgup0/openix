# Course correct: Openix against the "from scratch, for publication" goals

Written 2026-12-18 against `main` at `cafca07`. Phases 1-5 only. Phase 6 (Plan v2) is
gated on approval of the decision memo in section 5. Nothing in the repo was changed.
Items marked `[inferred]` were not confirmed by the owner and must be before Phase 6.
Items marked `[needs hardware]` cannot be settled without a C545.

Updated 2026-12-21, `main` at `1a89457`: Plan v2 approved, M1b done, upstream v0.5.0
merged. Sections 1-3 still describe v0.3.0; what v0.5.0 changes for the audit is in the
addendum at the end of section 4.

## 1 - Inventory

**Docs found**

- `README.md` (342 lines): install, three certificate modes, pairing guide, entities, card.
- `docs/public-integration-and-firmware.md`: why the design is what it is. The source for
  every firmware constraint below.
- `docs/protocol.md`, `docs/research.md`: wire reference and the numbered hardware experiments.
- `docs/operations.md`: renewal, recovery, relay operation.
- `AGENTS.md`: invariants (identity binding, no flapping, fan shape, admin-only actions).

**Code map** (lines, excluding tests)

| Area | Lines | Contents |
| :--- | ---: | :--- |
| Integration core | ~3,900 | `mqtt_server.py` 952, `hub.py` 833, `acme.py` 721, `certs.py` 523, `protocol.py` 447, `auth_server.py` 297, entities ~550 |
| Setup and pairing UI | ~2,640 | `provisioning.py` 1,597 (two helper scripts embedded as templates), `config_flow.py` 1,043 |
| Card | 1,072 | `www/openix-card.js` |
| Relay | ~2,120 | Worker 1,049; Python relay 669 + its own ACME client 405 |
| `tools/` | ~1,630 | research-era servers, a third SoftAP implementation, a Node broker |
| Tests | ~11,400 | `tests/` 7,876 (HA stubbed, loopback TLS), `tests_ha/` 3,518 (real HA). 4 of 34 files use mocks. |

**Run story.** Installed through HACS as a custom repository. One config entry is the hub.
Upstream is four days old (first commit 2026-12-14, 15 commits, v0.3.0) and active.

**Firmware constraints that fix the architecture** (all from upstream's live experiments;
none re-verified here):

1. The purifier speaks only TLS 1.2 with static RSA key exchange and an RSA-2048 server key.
2. It trusts only Amazon Root CA 1. Let's Encrypt and private CAs are rejected, and no way
   to install a root was found.
3. So the broker needs a public hostname and a certificate from AWS ACM public ACME, which
   lasts 45 days.
4. The purifier fetches its client certificate from an unauthenticated `/auth` URL whose
   request carries only its MAC. The protocol has no field for a secret.
5. The client-side handshake takes about 14.5 s.
6. Pairing needs raw TCP to the purifier's own Wi-Fi hotspot, which a browser or phone
   cannot do. A computer with Wi-Fi and a terminal is required.

## 2 - Friction ledger `[inferred]`

No owner walkthrough yet, so this is a manual-step census of the documented setup, ranked
by my estimate of where a marketplace user gives up.

| Rank | Friction | Sev | Source | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Add a DNS record on the router by hand before anything works | S1 | constraint 3: the public name must resolve to a private address | A-06 |
| 2 | Every Quick Setup install stops working within 45 days if one volunteer's relay, domain or AWS account goes away | S1 | constraint 3 plus a single operator | A-02 |
| 3 | Pairing needs a Wi-Fi laptop, a pasted terminal command, a manual hotspot join and a typed Wi-Fi password, per purifier | S2 | constraint 6 | A-05 |
| 4 | Port 443 must be free on the Home Assistant host during pairing | S3 | constraint 4 (untested on another port) | not audited |
| 5 | Changing the hostname or port means pairing every purifier again | S3 | purifier stores both | accepted |

Deliberate gates, not defects: opening the pairing window, naming the purifier.

## 3 - Goal sheet

**Outcomes** (owner's words, 2026-12-18)

- G1 "no HW mods, no cost" and no Winix app or account.
- G2 "easy user experience, set up".
- G3 easy "maintenance".
- G4 "closing practical security gaps (particularly anything that can allow an attacker to
  use a purifier as a jumping off point to the rest of my lan)".
- G5 "publication into the HA marketplace" as well as own use.

**Protected behaviours** `[inferred]`: closed-case pairing in one pass; entities that do not
flap; one state update per user change; the HomeKit fan shape; restart and power-cut
recovery; private keys never leaving Home Assistant; the card.

**Demoted means:** "three certificate modes", "stateless relay", "two relay
implementations", "zero dependencies". Each serves G2 or G3 and must justify itself.

**Non-goals:** other Winix models; custom firmware; a phone app; post-quantum transport
(constraint 1 forbids it; record TLS 1.2 with RSA-2048 and AES-128 as an accepted residual
with the trigger "firmware gains TLS 1.3 or a replaceable root").

**Threat model (one line):** a hostile device on the same home network as the purifier,
including the purifier itself, trying to reach or take over Home Assistant; plus anonymous
internet callers of a public relay if one is operated.

## 4 - Audit

**What the purifier's network position can reach, and what it gets**

| Surface | Exposure | What three reviews found |
| :--- | :--- | :--- |
| Broker, port 8894, all interfaces, always on | TLS handshake before any identity check; MQTT parsing after | No route to code execution or to other Home Assistant data. No cap on waiting handshakes, so the host can be starved. One unescaped log line. |
| `/auth`, port 443, all interfaces, pairing window only | Unauthenticated | Issues a 25-year certificate for any MAC, including already-paired ones. Table eviction and token races can block pairing. No connection cap; each issue costs an RSA key generation. |
| `/openix/pair*` on Home Assistant's own port | Unauthenticated, window only | Redacted status; safe-host check. Nothing open. |
| The purifier's copy of the Wi-Fi password | Outside the integration | Only network separation helps. |

The honest reading for G4: nothing found lets a purifier-position attacker move into Home
Assistant. What a stolen or minted device certificate buys is control of one purifier and
false sensor readings. The real G4 exposures are (1) listeners inside the Home Assistant
process with no limits, and (2) the purifier sitting on the main network at all. Openix's
largest G4 contribution is that the purifier no longer needs the internet, so it can be
fenced to one port on one host; today that is possible but not presented as the normal setup
`[inferred]`.

**Forward trace**

| Goal | Status | Notes |
| :--- | :--- | :--- |
| G1 | Done | |
| G2 | Partial | ledger 1, 3, 4 |
| G3 | Partial | renewal is automatic, but see ledger 2 |
| G4 | Partial | A-04, A-11, A-12, A-15 |
| G5 | Blocked on decisions | relationship to upstream; who operates a relay; AWS terms for relay-issued names are unverified by upstream's own note |

**Verdicts**

| # | Mechanism | Steelman | Rent payer | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| A-01 | In-process mTLS broker, 45 s handshake allowance | Only shape that needs no second install and tolerates the slow handshake | G1, G2; constraints 1, 5 | KEEP |
| A-02 | Amazon-root certificate via relay or own ACME, auto-renewed | Only certificate the firmware accepts, with no AWS account for the user | G2; constraints 2, 3 | KEEP, but the single-operator dependency is unresolved (ledger 2) |
| A-03 | Two relay implementations and two ACME clients beside the integration's own | No lock-in to one host | none in the goal sheet | SIMPLIFY: one relay, in its own repository, with shared test vectors against the client |
| A-04 | `/auth` issues to any MAC; broker trusts the local CA for 25 years | Zero typing; the protocol has no room for a secret | G2 pays for zero typing only | SIMPLIFY: redesign issuance (below) |
| A-05 | Helper scripts embedded as templates; SoftAP protocol written three times | Zero-install on stock Python and PowerShell 5.1 | G2 | SIMPLIFY: one source per language, generated; keep the zero-install property |
| A-06 | Manual router DNS record | Works offline; keeps private addresses out of public DNS | G4 weakly; costs G2 heavily | DECIDE: see open decisions |
| A-07 | Unauthenticated pairing pages with redaction and host check | Helper cannot log in | (c) reachable | KEEP |
| A-08 | Identity binding, admin-only actions, single-update operations, reconnect grace, fan shape | Each traces to an observed hardware or HomeKit behaviour | (b) | KEEP |
| A-09 | `tools/` research servers and Node broker | Reproducing the experiments | none for users | DELETE from the published tree; archive on a branch |
| A-10 | Relay rate limits and ceiling | Protects the operator's ACME quota | (c), only if a public relay is run | KEEP for an operator; irrelevant otherwise |
| A-11 | No connection or handshake caps on either listener | none; an omission | (c): reachable from the purifier's position, takes down Home Assistant | ADD |
| A-12 | Raw topic in a log line; raw SSIDs printed by helpers | none; omissions | (c) | FIX |
| A-13 | Fixed temp filename in the Mac/Linux command | Simple one-liner | none | FIX (one line) |
| A-14 | Three certificate modes | Exit routes from the relay | G3 | KEEP |
| A-15 | Listeners bind every interface; isolation is undocumented as the default | Works on any install without questions | G2 | SIMPLIFY: keep the default, add a setup-time recommendation and a bind option |

**Issuance redesign (A-04), in outline.** No extra user step in any layer.

1. One certificate per MAC per window; an already-paired MAC is refused unless the user
   chose to re-pair that purifier.
2. The broker accepts only the certificate fingerprint recorded for each purifier, so a
   certificate minted in an old window is worthless once the purifier is re-paired or removed.
3. The fingerprint is stored only when the user completes the existing name-and-area step.
4. If the firmware tolerates a path in the `/auth` URL, the helper hands the purifier a URL
   containing a per-window secret, so nothing else on the network can ask at all
   `[needs hardware]`. Without it, a race for a brand-new MAC stays possible but is visible:
   the real purifier fails to pair.

Layers 1-3 change stored data and the trust boundary. Layer 4 depends on one experiment.

**Not audited this pass** (not acquitted): the card internals, `config_flow.py` structure,
translations, the quality-scale file, coverage numbers, whether `/auth` works off port 443.

**Addendum 2026-12-21: upstream v0.5.0 (five commits, about 1,000 lines)**

Upstream now accepts any Winix Air01 model id, adds C710 attributes (PM2.5, air
purification index, child lock, display brightness), a `select` platform and model-matched
card art. Read in full: the integration's Python diff. Read for one question only (does
the model string reach markup): the card diff. It does not; the model is used for a
pattern test and a cache key.

Who can reach the two findings below: any client holding a certificate the broker
accepts, speaking for its own device id. Today that includes any host on the network that
asked `/auth` during a pairing window (A-04), so M2 narrows both but does not remove them.

| # | Mechanism | Steelman | Rent payer | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| A-16 | `seen_attributes`: every attribute key a purifier reports is kept in a set, saved to `openix.device_states`, listed in diagnostics, and each new key fires a dispatcher signal | Lets entities appear for models nobody has tested, without a model table | G1 for untested models | SIMPLIFY: keep the idea, record only keys the integration knows (a fixed list), cap the set |
| A-17 | Model id taken from the MQTT topic or payload with no format check, then logged, saved, shown as the device model and name | Accepts models upstream has not listed | G1 | FIX: same pattern and length limit as the device id |
| A-18 | Feature support guessed from a model-name prefix (`C710`, `C545`) as well as from seen attributes | Entities exist before the first report arrives | G2 | KEEP; note that a client can rename its own model and so add or drop its own entities |
| A-19 | `async_set_display_brightness` raises a bare `ValueError` | none; an omission | quality bar (translated errors) | FIX, low priority: unreachable through the select entity, reachable from code |

Measured for A-16 (2026-12-21, `protocol.py` driven directly, no broker): 20,000 reports
with a fresh 200-character key each leave 20,000 entries and a 4.2 MB state payload, and
the set survives a save and restore. Nothing caps it across packets; the save is debounced
to once per 10 s. For A-17: `CONTROL_TOPIC_RE` accepts a model segment containing a line
break and 5,000 characters. Not measured: the same through a live TLS session, and what
Home Assistant does with a device name that long.

Effect on the G4 reading above: still no route from the purifier's position into Home
Assistant. A-16 adds a third exposure of the same kind as A-11: a certificate holder can
grow Home Assistant's memory and its storage file without limit and force a write every
10 s.

Other notes on v0.5.0:

- Upstream changed one broker test to expect a second device id to bind on one
  connection. The fork kept its own assertions (one certificate, one purifier).
- No `tests_ha` tests were added for the new entities. Combined coverage fell from 96 %
  to 95.02 %, the CI floor; `switch.py` is at 86 %.
- The persisted device record gained `model_id` and new state fields with no version id.
  Old records load. M2 adds its fingerprint field to the same record and should version it.
- The card now replaces the illustration markup when the model changes. The markup is
  static, but `AGENTS.md` says the card is never re-rendered through `innerHTML` on a
  state change; one of the two needs to give.
- Fan shape is unchanged: no new preset.

Not audited in v0.5.0 (not acquitted): the card's new drawing code beyond the one
question above, the new strings and icons, `docs/` changes, upstream's new tests.

## 5 - Decision memo

**Strategy: revise in place. Do not rebuild.**

**Evidence**

- Constraints 1-6 leave one workable skeleton. A from-scratch build ends at A-01, A-02 and
  A-05 again.
- The parts that are wrong sit at the edges: issuance (A-04), listener limits (A-11),
  duplication (A-03, A-05, A-09). The broker, codec and entities came through three reviews
  with nothing above low.
- The tests assert outcomes over real TLS sockets, not call sequences, so they are a usable
  safety net. Milestone 0 is not required.
- What the code knows about the firmware was learned on hardware. A rewrite cannot re-verify
  it without a purifier, and neither can I.

**Explicitly discarded:** `tools/` research code; the second relay implementation; a
separate add-on or external broker (worse setup, no isolation gain that a pure-Python parser
needs); a from-scratch codec.

**Open decisions (owner)**

1. **Upstream or separate publication.** Upstream is days old and active. Two integrations
   with the same domain cannot both be installed, and a separately published fork would lean
   on upstream's relay or need its own. Recommended: offer A-04, A-11, A-12, A-13 upstream
   and publish separately only if they are declined.
2. **Relay operator (ledger 2).** For publication, either someone commits to running the
   relay, or own-AWS becomes the recommended mode and Quick Setup is labelled as depending
   on a volunteer service. This matters more to marketplace users than any audit finding.
3. **Router DNS step (A-06).** The relay could publish the private address so no router
   change is needed. Cost: the relay gains a DNS write credential, a private address
   appears in public DNS under a random name, and routers with rebinding protection still
   need the manual step.
4. **Minimum Home Assistant version (added 2026-12-20, see M1b).** Settled 2026-12-21:
   raised from 2026.10.0 to 2026.11.0, the oldest release the new harness installs.

**Risks**

- Fingerprint pinning could lock out a purifier that re-requests its certificate by itself
  `[needs hardware]`. Mitigation: re-pair path, and ship pinning behind the experiment.
- Diverging from an active upstream makes every later merge harder. Mitigation: decision 1.

**Approval:** owner approved "revise in place" on 2026-12-18. Decision 1 settled: develop
and test in the fork on two real purifiers, then offer upstream. Decisions 2 and 3 are
still open and are carried as gates in Plan v2.

## 6 - Plan v2

### Spec v2

- **Outcomes:** G1-G5 unchanged.
- **Acceptance criteria:** the protected behaviours in section 3 `[inferred, confirm]`,
  plus: every existing test passes unchanged unless a change to it is approved by name.
- **Friction budget:** pairing adds zero user steps over today (one pasted command, one
  hotspot join, one password, one name form). Hub setup adds zero fields. No new
  dependency in `manifest.json`.
- **Security budget (G4):** a device on the purifier's network can not (a) obtain a
  certificate the broker accepts for a purifier it is not, (b) keep access after that
  purifier is re-paired or removed, (c) hold more than a fixed number of sockets or
  handshakes on either listener.
- **Non-goals with re-entry criteria**
  - Custom or modified firmware: when a signed-image format and a closed-case recovery
    path are both known.
  - Separate add-on or external broker: when a memory-safety or parser defect is found in
    the in-process broker.
  - Post-quantum or TLS 1.3 transport: when the firmware supports it.
  - Phone-only pairing: when someone commits to a native app.
  - Second relay implementation: when a self-hoster who cannot use the kept one asks.

### Milestones

**M1 - Hardware experiments (no product code).** These decide the M2 design. Run on the
spare purifier first, then the second. Record each in `docs/research.md` as a numbered
experiment, with MAC and address redacted.

| # | Question | Decides |
| :--- | :--- | :--- |
| E1 | Does the purifier accept an `/auth` URL with an extra path segment and call it unchanged? | M2 layer 4 (per-window secret) |
| E2 | When the broker refuses its certificate, does the purifier retry the same one, re-request `/auth`, or give up? Same question after a power cycle and after a Wi-Fi drop. | whether fingerprint pinning can lock a unit out |
| E3 | Does pairing work with `/auth` on a port other than 443? | ledger 4 |
| E4 | Does the purifier refuse an expired server certificate, and does a cold boot with NTP blocked still connect? | what a dead relay actually costs (ledger 2); isolation guidance |
| E5 | With the purifier firewalled to DNS, NTP and the broker port only, does it stay connected for 48 h? | A-15 guidance |

Done when: all five have a written result. A result of "inconclusive" is a result.

**M1b - Current test harness and CI (no product code).** Added 2026-12-20 after reviewing
the owner's Fanimation integration. Independent of M1 and can run alongside it; must be
finished before M2 code starts, so the issuance redesign is developed against a Home
Assistant release that users actually run.

- Finding that pays the rent: the `tests_ha` and mypy gates resolve
  `pytest-homeassistant-custom-component` 0.13.375, which stops at Home Assistant
  2026.10.4 (checked in the test container 2026-12-20). Every Home Assistant gate result
  recorded so far is against that release. Nothing has been run on 2026.11 or 2026.12.
- Move `tests_ha` and the mypy gate to `pytest-homeassistant==<HA version>`, pinned to one
  stable release (needs Python 3.14.2 or newer). A test dependency change: the reason,
  the alternative (stay frozen) and the pin are stated in the commit body.
- Test files change only where the harness import path or fixture names force it. Each
  such change is listed for approval by name before it is made; no assertion is weakened.
- Failures that appear on the newer release are recorded first, then fixed one per commit.
  A failure that needs a behaviour change stops for approval.
- Add `.github/workflows`: hassfest and HACS validation, ruff check and format check,
  mypy, both test suites with the 95 % coverage floor as a gate, worker tests. Every
  workflow starts from `permissions: {}`. Add Dependabot for actions and test pins.
- Add a ruff config matching the house style, with the bandit (`S`) rules on. Existing
  findings are listed, not mass-fixed: formatting churn stays out of the security
  branches. `[open: format the tree once in its own commit, or check changed files only]`
- Update the verification commands in `AGENTS.md` and the container script to match.
- Open decision 4: the minimum Home Assistant version in `hacs.json`. Either raise it to
  the oldest release the new harness can test, or keep 2026.10.0 and say it is untested.

Done when: both suites and mypy pass on the pinned release in the container, the
workflows pass on a fork push, and the measured coverage figure is written down.

**M1b result (done 2026-12-21, fork PRs 8 and 9).**

- Harness: `pytest-homeassistant[bluetooth]==2026.12.3` in `requirements_test.txt`. The
  only test change was the package name in five import lines. `tests_ha` passed
  unchanged on 2026.11.0, 2026.12.2 and 2026.12.3; no product change was needed.
- The bluetooth extra is required: without it every test errors at setup.
- CI on `main`: hassfest, HACS validation, both suites, mypy, worker checks all pass.
  Coverage gate at 95 %; measured 96 % before the v0.5.0 merge, 95.02 % after.
- Ruff runs report-only: 370 findings and 40 unformatted files before v0.5.0, not
  re-counted since. Triage and the format decision are still open.
- CI exposed a defect in the pairing helpers that predates the fork: after the handshake
  they retried both MAC cases on later replies and accepted a wrong-key result about once
  in 256. Fixed in all three copies with a pinned-key test for the Python helper (PR 9).
  The PowerShell helper has no such test. Not tried on a purifier.
- The fork now has Issues enabled and six topics, which HACS validation requires.
- Left out: Dependabot does not watch `relay/requirements.txt`.

**M2 - Issuance redesign (A-04).** Layers 1-3 always; layer 4 only if E1 passed. Pinning
ships enabled only if E2 shows no lockout, otherwise behind a re-pair prompt. Persisted
data gains a per-purifier certificate fingerprint with a version id; purifiers paired
before M2 adopt the fingerprint of the certificate they next present, once, while no
pairing window is open. Design is written up and approved before code. Done when: the
security budget items (a) and (b) are each demonstrated by a failing-then-passing test,
and both real purifiers pair, survive a Home Assistant restart, and re-pair.

**M3 - Listener limits and small fixes (A-11, A-12, A-13, A-16, A-17, A-19).** Bound
`seen_attributes` to known keys and validate the model id (addendum in section 4); these
two come first, since they are reachable today. Caps on concurrent sockets
and in-flight handshakes for both listeners, sized so two or more purifiers reconnecting
together (about 15 s each) are never refused. Escape the logged topic and printed Wi-Fi
names; unique temp file in the Mac/Linux command. Done when: budget item (c) has a test,
A-16 and A-17 each have a failing-then-passing test, and both purifiers reconnect together
after a broker restart.

**M4 - Isolation as the documented normal (A-15).** Only if E5 passed. Setup text and
`docs/operations.md` state the exact rules a fenced purifier needs; optional bind address
in options. Done when: one purifier has run fenced for a week.

**M5 - Pruning (A-03, A-05, A-09).** Remove `tools/` research servers and the second
relay from the published tree (archived on a branch); one source for the SoftAP protocol
with shared vectors. Last, because it touches nothing a user sees and makes upstream
diffs noisier.

**M6 - Publication readiness (Marketplace).** Added 2026-12-20. "Marketplace" here is the
store built into Home Assistant since 2026.11 (HACS folded into core), not a separate
HACS listing. The facts below come from the owner's Fanimation repo and notes and are
re-checked against Home Assistant documentation before any of them is acted on.

- Tests in `tests_ha` for the v0.5.0 entities (select, child lock, the new sensors), so
  coverage is not sitting on the CI floor.
- Manifest: `categories` and `connectivity` values that fit a local Wi-Fi purifier;
  `loggers`; a decision on `quality_scale`; `documentation`, `issue_tracker` and
  `codeowners` set for whichever repository is published (fork or upstream).
- README: Marketplace install steps, with the HACS custom-repository and manual steps
  inside `ha-marketplace:exclude` markers; removal instructions; restart behaviour on
  install and upgrade stated as observed on a real instance.
- Entities: add `async_entity_id_changed` where an entity class has its own add or remove
  hook (`entity.py`), after confirming on 2026.11 or newer what a rename does today.
- `quality_scale.yaml`: diff the rule list against the current upstream list by hand
  (hassfest does not check this file for custom integrations).
- Release titles as version-free feature lists; README acknowledgment wording
  `[open: ask the owner once, then record it]`.
- Items that stand alone (manifest fields, README markers, the rename hook) go on their
  own branches so they can be offered upstream without the security work.

Done when: HACS validation and hassfest pass in CI, and a clean install from the store
flow on a real 2026.12 instance reaches a paired purifier using only the README.

**Order:** M1 and M1b in parallel, then M2, M3, M4, M5, M6. M6 items that do not depend
on M2-M5 may be pulled forward if an upstream offer is wanted sooner.

**Gated on open decisions:** relay operator (decision 2) and relay-published DNS
(decision 3). Neither is started until the owner decides. Decision 4 (minimum Home
Assistant version) gates the end of M1b only.

### Salvage map - code and state

| Asset | Action | Note |
| :--- | :--- | :--- |
| `mqtt_server.py`, `protocol.py`, entities, card | keep as is | M3 adds limits at the accept path only |
| `auth_server.py`, issuance half of `certs.py`, pairing half of `hub.py` | rework in M2 | |
| `provisioning.py` helpers | rework in M5; M2 touches only the URL they are given | |
| `relay/worker/` | keep | |
| `relay/server.py`, `relay/acme_client.py`, `tools/` | archive branch, then remove | |
| Stored hub state (`openix.device_states`, device records, Local Device CA) | migrate in place | add fingerprint field; never regenerate the CA |
| Existing 25-year device certificates on purifiers | keep | adopted by fingerprint in M2 |
| `COURSE-CORRECT.md` | keep out of upstream PRs | |

### Execution rules

- One topic branch per milestone in the fork, so each can be offered upstream separately.
  Commits are asked for, not assumed; conventional prefixes; bodies explain why and cite
  the A-number. No attribution lines.
- Any new check or limit names its rent payer in the commit body.
- Gates per milestone: both test suites, mypy, worker tests, in the Linux container (from
  M1b on, against the pinned current release, and in CI); plus the named real-purifier
  check. A gate that did not run is reported as not run.
- Re-run the manual-step census at the end of M2 and M4 against the friction budget.
