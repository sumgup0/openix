/**
 * Node 22+ automated test suite for the Openix Cloudflare Worker relay.
 * Verifies Ed25519 signing, PKCS#10 RSA-2048 CSR ASN.1 parsing & signature check,
 * SAN enforcement, tampered/wrong-size CSR rejection, and RS256 ACMEv2 flow.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import worker, {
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
// Rate limiting (R1): IPv6 /64 buckets, global daily ceiling, shared KV counters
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

/** In-memory stand-in for a Workers KV namespace binding (get / put with expirationTtl). */
class FakeKv {
  constructor() {
    this.store = new Map();
    this.ttls = new Map();
  }
  async get(key) {
    return this.store.has(key) ? this.store.get(key) : null;
  }
  async put(key, value, options = {}) {
    this.store.set(key, String(value));
    this.ttls.set(key, options.expirationTtl);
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

// 13. With a KV binding the counters live in KV: a counter another isolate wrote is honoured
await withFetch(acmeDown, async () => {
  const kv = new FakeKv();
  kv.store.set(`rate:ip:${today}:203.0.113.50`, "1");
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_PER_IP_DAY: "1" };
  const res = await worker.fetch(issueRequest(fixtures.good, "203.0.113.50"), env);
  assert.equal(res.status, 429, "an IP counter already at the limit in KV must block");
});

// 14. KV global ceiling: rejected requests do not spend it, and keys expire on their own
await withFetch(acmeOk(), async () => {
  const kv = new FakeKv();
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_GLOBAL_DAY: "1" };
  const rejected = await worker.fetch(issueRequest(badSig, "203.0.113.60"), env);
  assert.equal(rejected.status, 400);
  const a = await worker.fetch(issueRequest(fixtures.good, "203.0.113.61"), env);
  assert.equal(a.status, 200, "an invalid request must not consume the global ceiling");
  const b = await worker.fetch(issueRequest(fixtures.good2, "203.0.113.62"), env);
  assert.equal(b.status, 429);
  assert.equal(kv.store.get(`rate:global:${today}:all`), "1");
  for (const [key, ttl] of kv.ttls) assert.ok(ttl >= 86400, `${key} must carry an expirationTtl`);
});

// 15. A bad signature cannot burn another installation's daily bucket
await withFetch(acmeDown, async () => {
  const kv = new FakeKv();
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_PER_INSTALL_DAY: "1" };
  for (let i = 0; i < 3; i++) {
    const forged = await worker.fetch(issueRequest(badSig, `203.0.113.7${i}`), env);
    assert.equal(forged.status, 400);
  }
  const real = await worker.fetch(issueRequest(fixtures.good, "203.0.113.79"), env);
  assert.equal(real.status, 502, "the real owner still reaches ACME");
});

// 20. A failing KV (exception, write quota) never turns into an uncaught 500: the request falls
//     back to the in-isolate counters and the operator sees one error line for it
for (const broken of ["get", "put"]) {
  await withFetch(acmeOk(), async () => {
    const kv = new FakeKv();
    kv[broken] = async () => {
      throw new Error(`KV ${broken} failed: daily write limit exceeded`);
    };
    const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_GLOBAL_DAY: "100" };
    let res;
    const errors = await capture("error", async () => {
      res = await worker.fetch(issueRequest(fixtures.good, `203.0.113.10${broken.length}`), env);
    });
    assert.equal(res.status, 200, `KV ${broken} failure must not break issuance`);
    assert.equal(errors.filter((e) => /KV/.test(e)).length, 1, errors.join("\n"));
  });
}

// 21. Requests that fail verification never write to KV (KV has a daily write quota)
{
  const kv = new FakeKv();
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv };
  for (const body of [{}, badSig, fixtures.wrong_host]) {
    const res = await worker.fetch(issueRequest(body, "203.0.113.110"), env);
    assert.equal(res.status, 400);
  }
  assert.equal(kv.store.size, 0, [...kv.store.keys()].join(","));
}

// 22. Allowances are reserved before ACME is called and never refunded, so a failing upstream
//     cannot be hammered for free; a refused (429) request reserves nothing
await withFetch(acmeDown, async () => {
  const kv = new FakeKv();
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_GLOBAL_DAY: "5", OPENIX_RATE_PER_INSTALL_DAY: "1" };
  const first = await worker.fetch(issueRequest(fixtures.good, "203.0.113.120"), env);
  assert.equal(first.status, 502);
  const retry = await worker.fetch(issueRequest(fixtures.good, "203.0.113.121"), env);
  assert.equal(retry.status, 429, "the failed attempt used the installation's allowance");
  assert.equal(kv.store.get(`rate:global:${today}:all`), "1", "the refused retry reserved nothing");
  assert.equal(kv.store.get(`rate:ip:${today}:203.0.113.121`), undefined);
});

// 23. During a KV outage the in-isolate fallback still enforces the global cap
await withFetch(acmeDown, async () => {
  const kv = new FakeKv();
  kv.get = async () => {
    throw new Error("KV down");
  };
  const env = { ...ISSUE_ENV, OPENIX_RATE_KV: kv, OPENIX_RATE_GLOBAL_DAY: "0" };
  await capture("error", async () => {
    const res = await worker.fetch(issueRequest(fixtures.good2, "203.0.113.130"), env);
    assert.equal(res.status, 429);
  });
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

console.log("[OK] All 25 Cloudflare Worker relay crypto, CSR, body-cap, ACME timeout, rate-limit and install-id tests passed!");
