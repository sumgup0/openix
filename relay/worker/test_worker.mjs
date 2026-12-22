/**
 * Node 22+ automated test suite for the Openix Cloudflare Worker relay.
 * Verifies Ed25519 signing, PKCS#10 RSA-2048 CSR ASN.1 parsing & signature check,
 * SAN enforcement, tampered/wrong-size CSR rejection, and RS256 ACMEv2 flow.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import worker, {
  OpenixRateCounter,
  deriveHostname,
  issueViaAcme,
  rateKeyForIp,
  verifyCsrForHostname,
  verifySignedIssueRequest,
} from "./src/index.js";

function b64u(buf) {
  return Buffer.from(buf).toString("base64url");
}

// Generate real Ed25519 key + RSA-2048 CSR + wrong-SAN CSR + RSA-4096 CSR via Python cryptography
const fixtures = JSON.parse(
  execFileSync("python3", [
    "-c",
    `
import base64, datetime, hashlib, json, time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

id_key = ed25519.Ed25519PrivateKey.generate()
raw_pub = id_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
host = f"u-{hashlib.sha256(raw_pub).hexdigest()[:12]}.ox.15ch.uk"

def make_signed(csr_host, bits=2048, key=None):
    key = key or id_key
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    k = rsa.generate_private_key(65537, bits)
    csr = (x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, csr_host)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(csr_host)]), critical=False)
        .sign(k, hashes.SHA256()))
    der = csr.public_bytes(serialization.Encoding.DER)
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    ts = int(time.time())
    msg = f"openix-issue:{ts}:{hashlib.sha256(der).hexdigest()}".encode()
    return {
        "public_key_b64": b64u(raw),
        "timestamp": ts,
        "csr_pem": pem,
        "signature_b64": b64u(key.sign(msg)),
    }

id_key2 = ed25519.Ed25519PrivateKey.generate()
raw_pub2 = id_key2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
host2 = f"u-{hashlib.sha256(raw_pub2).hexdigest()[:12]}.ox.15ch.uk"

def make_install():
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return make_signed(f"u-{hashlib.sha256(raw).hexdigest()[:12]}.ox.15ch.uk", 2048, key)

# A stand-in chain whose leaf names "Amazon Root CA 1" / "Amazon" as issuer, which is what the
# Worker's chain check accepts, so the fake ACME server below can complete an issuance.
root_key = ec.generate_private_key(ec.SECP256R1())
root_name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "Amazon Root CA 1"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Amazon"),
])
now = datetime.datetime.now(datetime.timezone.utc)
leaf = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
    .issuer_name(root_name)
    .public_key(rsa.generate_private_key(65537, 2048).public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(days=1))
    .not_valid_after(now + datetime.timedelta(days=45))
    .sign(root_key, hashes.SHA256()))

print(json.dumps({
    "fake_chain_pem": leaf.public_bytes(serialization.Encoding.PEM).decode(),
    "expected_host": host,
    "raw_pub_b64": b64u(raw_pub),
    "good": make_signed(host, 2048),
    "wrong_host": make_signed("evil.ox.15ch.uk", 2048),
    "wrong_bits": make_signed(host, 3072),
    "good2": make_signed(host2, 2048, id_key2),
    # Distinct installations for the concurrent-burst tests.
    "many": [make_install() for _ in range(10)],
    "acme_key_pem": ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode(),
}))
`,
  ]).toString("utf8")
);

// 1. /health endpoint
{
  const res = await worker.fetch(new Request("https://openix.15ch.uk/health"), {
    OPENIX_BASE_DOMAIN: "ox.15ch.uk",
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.base_domain, "ox.15ch.uk");
}

// 2. /v1/hostname matches Python deterministic derivation byte-for-byte
{
  const res = await worker.fetch(
    new Request("https://openix.15ch.uk/v1/hostname", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64 }),
    }),
    { OPENIX_BASE_DOMAIN: "ox.15ch.uk" }
  );
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.hostname, fixtures.expected_host);
}

// 3. Valid RSA-2048 signed CSR passes full ASN.1 + Web Crypto verification
{
  const verified = await verifySignedIssueRequest(fixtures.good, "ox.15ch.uk");
  assert.equal(verified.hostname, fixtures.expected_host);
  assert.ok(verified.csrDer.length > 200);
}

// 4. Wrong SAN hostname is rejected even with valid Ed25519 signature
await assert.rejects(
  () => verifySignedIssueRequest(fixtures.wrong_host, "ox.15ch.uk"),
  /must match|SAN must contain only/
);

// 5. Non-RSA-2048 CSR is rejected (C545 requires RSA-2048)
await assert.rejects(
  () => verifySignedIssueRequest(fixtures.wrong_bits, "ox.15ch.uk"),
  /2048 bits/
);

// 6. Expired timestamp is rejected
await assert.rejects(
  () =>
    verifySignedIssueRequest(
      { ...fixtures.good, timestamp: fixtures.good.timestamp - 1000 },
      "ox.15ch.uk"
    ),
  /timestamp/
);

// 7. Tampered signature is rejected
await assert.rejects(
  () =>
    verifySignedIssueRequest(
      { ...fixtures.good, signature_b64: b64u(new Uint8Array(64)) },
      "ox.15ch.uk"
    ),
  /signature/
);

// 8. Oversized request bodies are refused before parsing (streamed body, no Content-Length)
for (const path of ["/v1/hostname", "/v1/issue"]) {
  const res = await worker.fetch(
    new Request(`https://openix.15ch.uk${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64, pad: "x".repeat(40000) }),
    }),
    {
      OPENIX_BASE_DOMAIN: "ox.15ch.uk",
      OPENIX_ACME_DIRECTORY: "https://acme.example/directory",
      OPENIX_ACME_ACCOUNT_KEY_PEM: fixtures.acme_key_pem,
    }
  );
  assert.equal(res.status, 413, path);
}

// 9. Malformed ASN.1 lengths are rejected (a 4-byte length >= 2^31 must not wrap negative)
await assert.rejects(
  () => verifyCsrForHostname(Uint8Array.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]), "x.ox.15ch.uk"),
  /Truncated ASN\.1 value/
);

// 10. Every ACME call carries an abort timeout so a stalled server cannot hang the request
{
  let signal;
  await assert.rejects(
    () =>
      issueViaAcme(
        {
          OPENIX_ACME_DIRECTORY: "https://acme.example/directory",
          OPENIX_ACME_ACCOUNT_KEY_PEM: fixtures.acme_key_pem,
        },
        fixtures.expected_host,
        new Uint8Array(1),
        async (_url, init) => {
          signal = init?.signal;
          throw new Error("stub network down");
        }
      ),
    /stub network down/
  );
  assert.ok(signal instanceof AbortSignal, "ACME fetch must be given an AbortSignal");
}

// ---------------------------------------------------------------------------
// Rate limiting (R1): IPv6 /64 buckets, global daily ceiling, shared Durable Object counters
// ---------------------------------------------------------------------------

const ISSUE_ENV = {
  OPENIX_BASE_DOMAIN: "ox.15ch.uk",
  OPENIX_ACME_DIRECTORY: "https://acme.example/directory",
  OPENIX_ACME_ACCOUNT_KEY_PEM: fixtures.acme_key_pem,
};

function issueRequest(body, ip) {
  return new Request("https://openix.15ch.uk/v1/issue", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify(body),
  });
}

/** Run fn with the global fetch (used for ACME) replaced, so nothing leaves the process. */
async function withFetch(stub, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = stub;
  try {
    return await fn();
  } finally {
    globalThis.fetch = real;
  }
}

const acmeDown = async () => {
  throw new Error("stub upstream down");
};

/** Resolve after ms milliseconds (stands in for a network or storage round trip). */
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * In-memory stand-in for Durable Object storage (async get / put / deleteAll over a Map, each
 * with a little latency). get and put take a key or a list / object of keys, like the real API.
 * `writes` counts every put and deleteAll so a test can assert that nothing was written.
 */
class FakeStorage {
  constructor() {
    this.map = new Map();
    this.writes = 0;
  }
  async get(key) {
    await sleep(2);
    if (Array.isArray(key)) return new Map(key.filter((k) => this.map.has(k)).map((k) => [k, this.map.get(k)]));
    return this.map.get(key);
  }
  async put(key, value) {
    await sleep(2);
    this.writes++;
    const entries = typeof key === "object" ? Object.entries(key) : [[key, value]];
    for (const [k, v] of entries) this.map.set(k, structuredClone(v));
  }
  async deleteAll() {
    await sleep(2);
    this.writes++;
    this.map.clear();
  }
}

/**
 * Stand-in for a Durable Object namespace binding: idFromName -> id, get(id) -> stub whose fetch
 * reaches the one OpenixRateCounter instance for that id. Calls to one object run one at a time
 * (a promise queue per object), which is what the input gate guarantees for an object that only
 * awaits storage. `fail` makes the stub throw (or, as a number, answer with that HTTP status).
 */
class FakeDurableObjectNamespace {
  constructor() {
    this.objects = new Map();
    this.calls = 0;
    this.fail = null;
  }
  idFromName(name) {
    return { name };
  }
  object(name = "global") {
    if (!this.objects.has(name)) {
      const state = { storage: new FakeStorage() };
      this.objects.set(name, { instance: new OpenixRateCounter(state, {}), state, queue: Promise.resolve() });
    }
    return this.objects.get(name);
  }
  get(id) {
    return {
      fetch: async (url, init) => {
        this.calls++;
        await sleep(5);
        if (this.fail instanceof Error) throw this.fail;
        if (typeof this.fail === "number") return new Response("{}", { status: this.fail });
        const obj = this.object(id.name);
        const run = obj.queue.then(() => obj.instance.fetch(new Request(url, init)));
        obj.queue = run.catch(() => {});
        return run;
      },
    };
  }
}

/** A minimal ACME server that completes every order with the fixture chain. */
function acmeOk(log = []) {
  const nonce = { "Replay-Nonce": "n" };
  return async (url, init = {}) => {
    const method = init.method || "GET";
    log.push(`${method} ${url}`);
    if (url === ISSUE_ENV.OPENIX_ACME_DIRECTORY) {
      return Response.json({
        newNonce: "https://acme.example/nonce",
        newAccount: "https://acme.example/acct",
        newOrder: "https://acme.example/order",
      });
    }
    if (method === "HEAD") return new Response(null, { headers: nonce });
    const reply = (body, status, extra = {}) =>
      new Response(typeof body === "string" ? body : JSON.stringify(body), {
        status,
        headers: { ...nonce, ...extra },
      });
    if (url.endsWith("/acct")) return reply({}, 200, { Location: "https://acme.example/acct/1" });
    if (url.endsWith("/order")) {
      return reply({ status: "ready", finalize: "https://acme.example/fin" }, 201, {
        Location: "https://acme.example/order/1",
      });
    }
    if (url.endsWith("/fin")) return reply({ status: "valid", certificate: "https://acme.example/cert" }, 200);
    if (url.endsWith("/cert")) return reply(fixtures.fake_chain_pem, 200);
    throw new Error(`unexpected ACME call ${method} ${url}`);
  };
}

/** Collect console.<level> lines while fn runs. */
async function capture(level, fn) {
  const real = console[level];
  const lines = [];
  console[level] = (...args) => lines.push(args.join(" "));
  try {
    await fn();
  } finally {
    console[level] = real;
  }
  return lines;
}

const badSig = { ...fixtures.good, signature_b64: b64u(new Uint8Array(64)) };
const today = Math.floor(Date.now() / 86400_000);

// 11. Every address in one IPv6 /64 shares a single per-IP bucket (a /64 is one subscriber)
{
  const env = { ...ISSUE_ENV, OPENIX_RATE_PER_IP_DAY: "1" };
  const first = await worker.fetch(issueRequest({}, "2001:db8:aa:1::1"), env);
  assert.equal(first.status, 400);
  const second = await worker.fetch(issueRequest({}, "2001:db8:aa:1:ffff::2"), env);
  assert.equal(second.status, 429, "a second address in the same /64 must hit the same bucket");
  const otherNet = await worker.fetch(issueRequest({}, "2001:db8:aa:2::1"), env);
  assert.equal(otherNet.status, 400, "a different /64 has its own bucket");
  // IPv4-mapped IPv6 is the IPv4 client, not a fresh IPv6 bucket
  await worker.fetch(issueRequest({}, "198.51.100.77"), env);
  const mapped = await worker.fetch(issueRequest({}, "::ffff:198.51.100.77"), env);
  assert.equal(mapped.status, 429);
}

// 12. In-isolate global daily ceiling: once spent, further valid installs get a generic 429, and
//     the operator is warned once at 80 % and once when it is hit (not on every refusal)
await withFetch(acmeOk(), async () => {
  const env = { ...ISSUE_ENV, OPENIX_RATE_GLOBAL_DAY: "1" };
  let b;
  const warnings = await capture("warn", async () => {
    const a = await worker.fetch(issueRequest(fixtures.good, "198.51.100.12"), env);
    assert.equal(a.status, 200);
    b = await worker.fetch(issueRequest(fixtures.good2, "198.51.100.13"), env);
    assert.equal(b.status, 429);
    const again = await worker.fetch(issueRequest(fixtures.good2, "198.51.100.14"), env);
    assert.equal(again.status, 429);
  });
  const body = await b.json();
  assert.doesNotMatch(body.error, /installation|IP/, "the global ceiling message stays generic");
  assert.equal(warnings.filter((w) => /80%/.test(w)).length, 1, warnings.join("\n"));
  assert.equal(warnings.filter((w) => /ceiling reached/.test(w)).length, 1, warnings.join("\n"));
});

// 13. With the Durable Object bound the counters live in it: a counter another isolate wrote is
//     honoured
await withFetch(acmeDown, async () => {
  const ns = new FakeDurableObjectNamespace();
  const storage = ns.object().state.storage;
  storage.map.set("day", today);
  storage.map.set("ip:203.0.113.50", 1);
  const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns, OPENIX_RATE_PER_IP_DAY: "1" };
  const res = await worker.fetch(issueRequest(fixtures.good, "203.0.113.50"), env);
  assert.equal(res.status, 429, "an IP counter already at the limit in the object must block");
  assert.equal((await res.json()).error, "Rate limit exceeded for IP");
});

// 14. Durable Object global ceiling: rejected requests do not spend it
await withFetch(acmeOk(), async () => {
  const ns = new FakeDurableObjectNamespace();
  const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns, OPENIX_RATE_GLOBAL_DAY: "1" };
  const rejected = await worker.fetch(issueRequest(badSig, "203.0.113.60"), env);
  assert.equal(rejected.status, 400);
  const a = await worker.fetch(issueRequest(fixtures.good, "203.0.113.61"), env);
  assert.equal(a.status, 200, "an invalid request must not consume the global ceiling");
  const b = await worker.fetch(issueRequest(fixtures.good2, "203.0.113.62"), env);
  assert.equal(b.status, 429);
  assert.equal((await b.json()).error, "Relay is busy; try again later");
  assert.equal(ns.object().state.storage.map.get("global"), 1);
});

// 15. A bad signature cannot burn another installation's daily bucket
await withFetch(acmeDown, async () => {
  const ns = new FakeDurableObjectNamespace();
  const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns, OPENIX_RATE_PER_INSTALL_DAY: "1" };
  for (let i = 0; i < 3; i++) {
    const forged = await worker.fetch(issueRequest(badSig, `203.0.113.7${i}`), env);
    assert.equal(forged.status, 400);
  }
  await capture("error", async () => {
    const real = await worker.fetch(issueRequest(fixtures.good, "203.0.113.79"), env);
    assert.equal(real.status, 502, "the real owner still reaches ACME");
  });
});

// 20. A failing Durable Object (exception, non-OK status, malformed reply) fails closed: 503, no
//     ACME call at all, and one error line for the operator (no fallback to per-isolate memory,
//     which would silently remove the hard global ceiling)
for (const fail of [new Error("Durable Object reset because its code was updated"), 500, "malformed"]) {
  const log = [];
  await withFetch(acmeOk(log), async () => {
    const ns = new FakeDurableObjectNamespace();
    if (fail === "malformed") {
      ns.object().instance.fetch = async () => Response.json({ ok: "yes" });
    } else {
      ns.fail = fail;
    }
    const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns };
    let res;
    const errors = await capture("error", async () => {
      res = await worker.fetch(issueRequest(fixtures.good, "203.0.113.100"), env);
    });
    assert.equal(res.status, 503, String(fail));
    assert.deepEqual(await res.json(), { error: "Relay is busy; try again later" });
    assert.equal(log.length, 0, `no ACME call may be made when the counter fails: ${log.join(",")}`);
    assert.equal(errors.filter((e) => /Durable Object/.test(e)).length, 1, errors.join("\n"));
  });
}

// 21. Requests that fail verification never reach the Durable Object
{
  const ns = new FakeDurableObjectNamespace();
  const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns };
  for (const body of [{}, badSig, fixtures.wrong_host]) {
    const res = await worker.fetch(issueRequest(body, "203.0.113.110"), env);
    assert.equal(res.status, 400);
  }
  assert.equal(ns.calls, 0);
}

// 22. Allowances are reserved before ACME is called and never refunded, so a failing upstream
//     cannot be hammered for free; a refused (429) request reserves nothing
await withFetch(acmeDown, async () => {
  const ns = new FakeDurableObjectNamespace();
  const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns, OPENIX_RATE_GLOBAL_DAY: "5", OPENIX_RATE_PER_INSTALL_DAY: "1" };
  const storage = ns.object().state.storage;
  await capture("error", async () => {
    const first = await worker.fetch(issueRequest(fixtures.good, "203.0.113.120"), env);
    assert.equal(first.status, 502);
  });
  const writes = storage.writes;
  const retry = await worker.fetch(issueRequest(fixtures.good, "203.0.113.121"), env);
  assert.equal(retry.status, 429, "the failed attempt used the installation's allowance");
  assert.equal((await retry.json()).error, "Daily issuance limit reached for this installation");
  assert.equal(storage.map.get("global"), 1, "the refused retry reserved nothing");
  assert.equal(storage.map.get("ip:203.0.113.121"), undefined);
  assert.equal(storage.writes, writes);
});

// 23. A concurrent burst of verified requests (distinct installations and addresses) never places
//     more ACME orders than the global ceiling
{
  const log = [];
  await withFetch(acmeOk(log), async () => {
    const ns = new FakeDurableObjectNamespace();
    const env = { ...ISSUE_ENV, OPENIX_RATE_DO: ns, OPENIX_RATE_GLOBAL_DAY: "3" };
    const results = await Promise.all(
      fixtures.many.map((body, i) => worker.fetch(issueRequest(body, `192.0.2.${10 + i}`), env))
    );
    const orders = log.filter((l) => l === "POST https://acme.example/order").length;
    assert.equal(orders, 3, `ACME orders ${orders} for a ceiling of 3`);
    assert.equal(results.filter((r) => r.status === 200).length, 3);
    assert.equal(results.filter((r) => r.status === 429).length, fixtures.many.length - 3);
    assert.equal(ns.object().state.storage.map.get("global"), 3);
  });
}

// 26. Each refusal scope (checked ip, then install, then global) writes nothing
{
  const reserve = (obj, body) =>
    obj.instance.fetch(new Request("https://openix-rate-counter/reserve", { method: "POST", body: JSON.stringify(body) }));
  const limits = { perIp: 2, perInstall: 2, global: 5 };
  const cases = [
    [{ "ip:a": 2, "install:x": 2, global: 5 }, "ip"],
    [{ "ip:a": 1, "install:x": 2, global: 5 }, "install"],
    [{ "ip:a": 1, "install:x": 1, global: 5 }, "global"],
  ];
  for (const [seed, scope] of cases) {
    const obj = new FakeDurableObjectNamespace().object();
    const storage = obj.state.storage;
    storage.map.set("day", today);
    for (const [k, v] of Object.entries(seed)) storage.map.set(k, v);
    const before = JSON.stringify([...storage.map]);
    const res = await reserve(obj, { ipKey: "a", installId: "x", limits });
    assert.deepEqual(await res.json(), { ok: false, scope });
    assert.equal(storage.writes, 0, scope);
    assert.equal(JSON.stringify([...storage.map]), before, scope);
  }
  const obj = new FakeDurableObjectNamespace().object();
  obj.state.storage.map.set("day", today);
  const ok = await reserve(obj, { ipKey: "a", installId: "x", limits });
  assert.deepEqual(await ok.json(), { ok: true, globalUsed: 1 });
  for (const key of ["ip:a", "install:x", "global"]) assert.equal(obj.state.storage.map.get(key), 1, key);
  const bad = await reserve(obj, { ipKey: "a", installId: "x", limits: { perIp: -1, perInstall: 1, global: 1 } });
  assert.equal(bad.status, 400);
}

// 27. A new UTC day clears every counter of the old day before counting
{
  const obj = new FakeDurableObjectNamespace().object();
  const storage = obj.state.storage;
  storage.map.set("day", today - 1);
  storage.map.set("global", 5);
  storage.map.set("ip:a", 5);
  storage.map.set("install:old", 3);
  const res = await obj.instance.fetch(
    new Request("https://openix-rate-counter/reserve", {
      method: "POST",
      body: JSON.stringify({ ipKey: "a", installId: "x", limits: { perIp: 5, perInstall: 5, global: 5 } }),
    })
  );
  assert.deepEqual(await res.json(), { ok: true, globalUsed: 1 });
  assert.deepEqual(Object.fromEntries(storage.map), { day: today, "ip:a": 1, "install:x": 1, global: 1 });
}

// 28. Without the binding the in-isolate memory counters still enforce the per-install limit
await withFetch(acmeOk(), async () => {
  const env = { ...ISSUE_ENV, OPENIX_RATE_PER_INSTALL_DAY: "1" };
  const install = fixtures.many[0];
  const first = await worker.fetch(issueRequest(install, "198.51.100.150"), env);
  assert.equal(first.status, 200);
  const second = await worker.fetch(issueRequest(install, "198.51.100.151"), env);
  assert.equal(second.status, 429);
  assert.equal((await second.json()).error, "Daily issuance limit reached for this installation");
});

// 24. Upstream ACME detail never reaches the anonymous caller: a generic 502 with a reference,
//     and the detail is logged with that reference for the operator
await withFetch(
  async (url, init = {}) => {
    const method = init.method || "GET";
    if (url === ISSUE_ENV.OPENIX_ACME_DIRECTORY) {
      return Response.json({ newNonce: "https://acme.example/nonce", newAccount: "https://acme.example/acct", newOrder: "https://acme.example/order" });
    }
    if (method === "HEAD") return new Response(null, { headers: { "Replay-Nonce": "n" } });
    return new Response('{"detail":"account 7731 suspended: SECRET-UPSTREAM"}', { status: 403, headers: { "Replay-Nonce": "n" } });
  },
  async () => {
    let res;
    const errors = await capture("error", async () => {
      res = await worker.fetch(issueRequest(fixtures.good2, "203.0.113.140"), ISSUE_ENV);
    });
    assert.equal(res.status, 502);
    const body = await res.json();
    assert.doesNotMatch(JSON.stringify(body), /SECRET-UPSTREAM|7731/);
    assert.match(body.ref, /^[0-9a-f]{16}$/);
    assert.ok(body.error.includes(body.ref));
    assert.ok(errors.some((e) => e.includes(body.ref) && e.includes("SECRET-UPSTREAM")), errors.join("\n"));
  }
);

// 29. A finalize that AWS rate limits is retried on the same order, inside the 25 s signing window
{
  const RATE_LIMITED = "urn:ietf:params:acme:error:rateLimited";

  /** Run fn with every timer firing at once and moving Date.now() instead; returns the waits. */
  const withVirtualClock = async (fn) => {
    const real = { setTimeout: globalThis.setTimeout, now: Date.now };
    const waits = [];
    const clock = { offset: 0 };
    Date.now = () => real.now() + clock.offset;
    globalThis.setTimeout = (cb, ms = 0, ...args) => {
      if (ms < 1000) return real.setTimeout(cb, ms, ...args);
      waits.push(ms);
      clock.offset += ms;
      return real.setTimeout(cb, 0, ...args);
    };
    try {
      await fn(clock);
    } finally {
      globalThis.setTimeout = real.setTimeout;
      Date.now = real.now;
    }
    return waits;
  };

  /** acmeOk, except that the first `times` finalize calls are refused. */
  const refusing = (log, times, { status = 429, type = RATE_LIMITED, headers = {}, onRefuse = () => {} } = {}) => {
    const ok = acmeOk(log);
    let left = times;
    return async (url, init) => {
      const normal = await ok(url, init);
      if (!url.endsWith("/fin") || left-- <= 0) return normal;
      onRefuse();
      return new Response(JSON.stringify({ type }), { status, headers: { "Replay-Nonce": "n", ...headers } });
    };
  };
  const issue = (fetchStub) => issueViaAcme(ISSUE_ENV, fixtures.expected_host, new Uint8Array(1), fetchStub);
  const count = (log, path) => log.filter((l) => l === `POST https://acme.example/${path}`).length;

  for (const refusal of [{}, { type: "about:blank" }, { status: 403 }]) {
    const log = [];
    const waits = await withVirtualClock(async () => {
      assert.equal((await issue(refusing(log, 1, refusal))).hostname, fixtures.expected_host);
    });
    assert.equal(count(log, "fin"), 2);
    assert.equal(count(log, "order"), 1, "the same order is finalized again");
    assert.equal(waits.length, 1);
    assert.ok(waits[0] > 5000 && waits[0] <= 7000, `waited ${waits[0]} ms`);
  }

  // Retry-After is honoured from 1 to 10 whole seconds; anything else means the default wait
  for (const [value, min] of [["9", 9000], ["0", 5000], ["-3", 5000], ["1.5", 5000], ["soon", 5000], ["11", 5000], ["3600", 5000]]) {
    const waits = await withVirtualClock(() => issue(refusing([], 1, { headers: { "Retry-After": value } })));
    assert.equal(waits.length, 1);
    assert.ok(waits[0] > min && waits[0] <= min + 2000, `Retry-After ${value}: waited ${waits[0]} ms`);
  }

  // A lasting limit fails with the usual error after two retries, or sooner when the next wait
  // (or slow answers) would leave too little of the window for signing
  const slow = (clock) => ({ onRefuse: () => (clock.offset += 9000) });
  for (const [refusal, attempts] of [
    [() => ({}), 3],
    [() => ({ headers: { "Retry-After": "1" } }), 3], // the window has room for more: the cap decides
    [() => ({ headers: { "Retry-After": "10" } }), 2],
    [slow, 2],
  ]) {
    const log = [];
    await withVirtualClock((clock) =>
      assert.rejects(() => issue(refusing(log, 99, refusal(clock))), /ACME finalize failed \(429\).*rateLimited/)
    );
    assert.equal(count(log, "fin"), attempts);
  }

  // Other errors are not retried, even with a Retry-After
  for (const status of [403, 500, 503]) {
    const log = [];
    const refusal = { status, type: "urn:ietf:params:acme:error:serverInternal", headers: { "Retry-After": "2" } };
    const waits = await withVirtualClock(() =>
      assert.rejects(() => issue(refusing(log, 1, refusal)), new RegExp(`ACME finalize failed \\(${status}\\)`))
    );
    assert.equal(count(log, "fin"), 1);
    assert.deepEqual(waits, []);
  }

  // Retries and polling share the one 25 s deadline
  {
    const limited = refusing([], 2);
    const processing = () => new Response('{"status":"processing"}', { headers: { "Replay-Nonce": "n" } });
    const stub = async (url, init) => {
      if (url.endsWith("/order/1")) return processing();
      const resp = await limited(url, init);
      return url.endsWith("/fin") && resp.ok ? processing() : resp;
    };
    const waits = await withVirtualClock(() => assert.rejects(() => issue(stub), /Timed out/));
    const total = waits.reduce((a, b) => a + b, 0);
    assert.ok(waits.length > 3, "the order was polled after the retries");
    assert.ok(total <= 25000 + 1500, `waited ${total} ms in all`);
  }

  // A retried finalize so slow that the deadline has passed by its answer still gets one poll, and
  // an order that is valid by then succeeds instead of timing out unseen
  {
    const log = [];
    const limited = refusing(log, 1);
    let clock;
    const stub = async (url, init) => {
      if (url.endsWith("/order/1")) {
        log.push(`POST ${url}`);
        return new Response(JSON.stringify({ status: "valid", certificate: "https://acme.example/cert" }), {
          headers: { "Replay-Nonce": "n" },
        });
      }
      const resp = await limited(url, init);
      if (!url.endsWith("/fin") || !resp.ok) return resp;
      clock.offset += 25000; // the accepted retry answers only after the 25 s deadline
      return new Response('{"status":"processing"}', { headers: { "Replay-Nonce": "n" } });
    };
    await withVirtualClock(async (c) => {
      clock = c;
      assert.equal((await issue(stub)).hostname, fixtures.expected_host);
    });
    assert.equal(count(log, "fin"), 2);
    assert.equal(count(log, "order/1"), 1, "the order was polled once after the deadline had passed");
  }

  // The 16 s retry window is exact: with the jitter fixed, a second wait ending just inside it is
  // taken and one ending just outside it is not
  {
    const realRandom = Math.random;
    Math.random = () => 0.5; // every wait is 5000 + 500 + 750 = 6250 ms
    try {
      for (const [slowAnswerMs, taken] of [[3300, true], [3700, false]]) {
        // The second wait would end at 6250 + slowAnswerMs + 6250 ms after the first answer:
        // 15800 ms (inside) or 16200 ms (outside).
        const log = [];
        let refusals = 0;
        const waits = await withVirtualClock(async (clock) => {
          const slowSecond = { onRefuse: () => ++refusals === 2 && (clock.offset += slowAnswerMs) };
          const result = issue(refusing(log, 2, slowSecond));
          if (taken) assert.equal((await result).hostname, fixtures.expected_host);
          else await assert.rejects(result, /ACME finalize failed \(429\)/);
        });
        assert.equal(count(log, "fin"), taken ? 3 : 2, `second wait ending ${12500 + slowAnswerMs} ms in`);
        assert.deepEqual(waits, taken ? [6250, 6250] : [6250]);
      }
    } finally {
      Math.random = realRandom;
    }
  }

  // A retried request still spends one unit of each allowance
  {
    const log = [];
    const ns = new FakeDurableObjectNamespace();
    await withVirtualClock(() =>
      withFetch(refusing(log, 2), async () => {
        const res = await worker.fetch(issueRequest(fixtures.good, "203.0.113.150"), { ...ISSUE_ENV, OPENIX_RATE_DO: ns });
        assert.equal(res.status, 200);
      })
    );
    assert.equal(count(log, "fin"), 3);
    const counters = Object.fromEntries(ns.object().state.storage.map);
    assert.equal(counters.global, 1);
    const installs = Object.entries(counters).filter(([k]) => k.startsWith("install:"));
    assert.deepEqual(installs.map(([, n]) => n), [1]);
  }
}

// 25. The optional access key gate still admits the right key and refuses others
{
  const env = { OPENIX_BASE_DOMAIN: "ox.15ch.uk", OPENIX_ACCESS_KEY: "correct horse" };
  const call = (key) =>
    worker.fetch(
      new Request("https://openix.15ch.uk/v1/hostname", {
        method: "POST",
        headers: key === undefined ? {} : { "X-Openix-Key": key },
        body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64 }),
      }),
      env
    );
  assert.equal((await call("correct horse")).status, 200);
  for (const wrong of [undefined, "", "correct hors", "correct horse!", "CORRECT HORSE"]) {
    assert.equal((await call(wrong)).status, 401, String(wrong));
  }
}

// 16. Rate keys: /64 grouping, IPv4-mapped unwrapping, and one shared bucket for junk
assert.equal(rateKeyForIp("2001:DB8:0:1::5"), rateKeyForIp("2001:db8:0:1:ffff:ffff:ffff:ffff"));
assert.notEqual(rateKeyForIp("2001:db8:0:1::5"), rateKeyForIp("2001:db8:0:2::5"));
assert.equal(rateKeyForIp("::ffff:203.0.113.9"), "203.0.113.9");
assert.equal(rateKeyForIp("::ffff:cb00:7109"), "203.0.113.9");
assert.equal(rateKeyForIp("fe80::1%eth0"), rateKeyForIp("fe80::2"));
for (const junk of ["", "unknown", "1.2.3.256", "1::2::3", "1:2:3:4:5:6:7:8:9", "::g", ":1:2:3:4:5:6:7"]) {
  assert.equal(rateKeyForIp(junk), "unparsable", junk);
}

// ---------------------------------------------------------------------------
// Install-id length (R3): configurable 12..61 hex, fail closed, aligned with server.py
// ---------------------------------------------------------------------------

// 17. The Worker and the Python relay derive the same hostname for every allowed length
{
  const relayDir = fileURLToPath(new URL("..", import.meta.url));
  const lengths = [12, 13, 32, 61];
  const python = JSON.parse(
    execFileSync("python3", [
      "-c",
      `
import base64, json, sys
sys.path.insert(0, sys.argv[1])
from server import derive_hostname
raw = base64.urlsafe_b64decode(sys.argv[2] + "=" * (-len(sys.argv[2]) % 4))
print(json.dumps({n: derive_hostname(raw, "ox.15ch.uk", hex_len=n) for n in ${JSON.stringify(lengths)}}))
`,
      relayDir,
      fixtures.raw_pub_b64,
    ]).toString("utf8")
  );
  const raw = new Uint8Array(Buffer.from(fixtures.raw_pub_b64, "base64url"));
  for (const n of lengths) {
    const { hostname, installId } = await deriveHostname(raw, "ox.15ch.uk", n);
    assert.equal(hostname, python[n], `hex length ${n}`);
    assert.equal(installId.length, n);
  }
  assert.equal((await deriveHostname(raw, "ox.15ch.uk")).hostname, fixtures.expected_host);
}

// 18. OPENIX_INSTALL_ID_HEX_LEN drives /v1/hostname; malformed values fail closed on both routes
{
  const hostnameReq = () =>
    new Request("https://openix.15ch.uk/v1/hostname", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64 }),
    });
  const res = await worker.fetch(hostnameReq(), { OPENIX_BASE_DOMAIN: "ox.15ch.uk", OPENIX_INSTALL_ID_HEX_LEN: "32" });
  assert.equal(res.status, 200);
  const label = (await res.json()).hostname.split(".")[0];
  assert.equal(label.length, 2 + 32);
  assert.ok(label.startsWith(fixtures.expected_host.split(".")[0]));
  for (const junk of ["11", "62", "64", "0", "32.0", "abc"]) {
    const env = { ...ISSUE_ENV, OPENIX_INSTALL_ID_HEX_LEN: junk };
    const h = await worker.fetch(hostnameReq(), env);
    assert.equal(h.status, 500, `hostname with ${junk}`);
    const i = await worker.fetch(issueRequest(fixtures.good, "203.0.113.90"), env);
    assert.equal(i.status, 500, `issue with ${junk}`);
  }
}

// 18b. Hostnames that would not fit the CSR Common Name (64 chars) fail closed on both routes
{
  const base = "relay.example-operator.example"; // u- + 32 hex + . + 30 chars = 65
  const env = { ...ISSUE_ENV, OPENIX_BASE_DOMAIN: base, OPENIX_INSTALL_ID_HEX_LEN: "32" };
  const req = () =>
    new Request("https://openix.15ch.uk/v1/hostname", {
      method: "POST",
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64 }),
    });
  let res;
  const errors = await capture("error", async () => {
    res = await worker.fetch(req(), env);
  });
  assert.equal(res.status, 500);
  assert.ok(errors.some((e) => /OPENIX_INSTALL_ID_HEX_LEN/.test(e) && /OPENIX_BASE_DOMAIN/.test(e)), errors.join("\n"));
  await capture("error", async () => {
    assert.equal((await worker.fetch(issueRequest(fixtures.good, "203.0.113.91"), env)).status, 500);
  });
  const fits = await worker.fetch(req(), { ...env, OPENIX_INSTALL_ID_HEX_LEN: "31" });
  assert.equal(fits.status, 200, "exactly 64 characters is allowed");
}

// 19. verifySignedIssueRequest binds the CSR to the configured length
await assert.rejects(
  () => verifySignedIssueRequest(fixtures.good, "ox.15ch.uk", Date.now() / 1000, 32),
  /SAN must contain only|must match/
);

console.log("[OK] All 29 Cloudflare Worker relay crypto, CSR, body-cap, ACME timeout, finalize-retry, rate-limit and install-id tests passed!");
