// RFC 3161 timestamps: an outside timestamp authority (TSA) signs "these bytes existed at this time". Q-Shield has
// each signature stamped when it is made, so that when a key is later retired or revoked, what it signed before can
// still be told from what someone signed afterwards with a stolen copy: the date inside a report is set by whoever
// signs it; the time in a token is set by the authority.
//
// What is stamped, exactly: the signature's own bytes. The token's messageImprint is SHA-256 of them, so
//   openssl ts -verify -data ed25519.sig -in ed25519.tsr -CAfile tsa-root.pem
// checks one without this code.
//
// What a token is trusted for: its signature chains to a root the caller gives (pinned in KEYS.json, never read from
// the token), its signer is a timestamping certificate, and it covers exactly the bytes asked about. What is NOT
// checked: revocation of the authority's certificates (no CRL, no OCSP), and certificate policies. A token whose
// authority was later compromised would still read as valid here.
//
// Runs on Node and on Cloudflare Workers (nodejs_compat): node:crypto only.
import { X509Certificate, createHash, randomBytes, verify as verifySignature } from "node:crypto";

const OID = {
  signedData: "1.2.840.113549.1.7.2",
  tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",     // ESSCertID, SHA-1 of the signer's certificate
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",   // ESSCertIDv2, SHA-256 unless it says otherwise
  timeStamping: "1.3.6.1.5.5.7.3.8",
  sha256: "2.16.840.1.101.3.4.2.1",
};
const DIGESTS = { [OID.sha256]: "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512" };
// SignerInfo.signatureAlgorithm -> the digest it names (null: the SignerInfo's own digestAlgorithm). RSA PKCS#1 v1.5 and
// ECDSA, which is what timestamp authorities use. RSASSA-PSS is refused as "not supported", never guessed at.
const SIGNATURES = {
  "1.2.840.113549.1.1.1": null, "1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512",
};
const MAX_TOKEN_BYTES = 64 * 1024;       // a token with its certificates is 4 to 8 KB
const MAX_CHAIN = 6;

// --- DER, just enough to walk a token -------------------------------------------------------------------------------
/** One element at `at` in `buf`: its tag, its content and the whole element. Definite lengths only (DER). */
function read(buf, at = 0) {
  if (at + 2 > buf.length) throw new Error("cut short");
  const tag = buf[at];
  if ((tag & 0x1f) === 0x1f) throw new Error("a tag this reader doesn't know");
  let len = buf[at + 1], header = 2;
  if (len === 0x80) throw new Error("not DER (indefinite length)");
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || at + 2 + n > buf.length) throw new Error("a length that can't be read");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[at + 2 + i];
    header = 2 + n;
  }
  const start = at + header, end = start + len;
  if (end > buf.length) throw new Error("cut short");
  return { tag, end, body: buf.subarray(start, end), raw: buf.subarray(at, end) };
}
/** The elements inside a constructed one. */
function kids(node) {
  const out = [];
  for (let p = 0; p < node.body.length;) { const k = read(node.body, p); out.push(k); p = k.end; }
  return out;
}
const want = (node, tag, what) => { if (!node || node.tag !== tag) throw new Error(`${what} isn't where it should be`); return node; };
function oidOf(node) {
  const b = want(node, 0x06, "an object identifier").body;
  if (!b.length) throw new Error("an empty object identifier");
  const parts = [Math.min(2, Math.floor(b[0] / 40)), b[0] - 40 * Math.min(2, Math.floor(b[0] / 40))];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}
const hexOf = (bytes) => Buffer.from(bytes).toString("hex");
const sameBytes = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const hash = (name, bytes) => createHash(name).update(bytes).digest();

/**
 * "20261205034204Z" -> "2026-12-05T03:42:04Z"; with a fraction, "20261205034204.25Z" -> "2026-12-05T03:42:04.250Z".
 * The time is kept to the millisecond and never rounded down: a fraction finer than that goes UP to the next
 * millisecond, so a token is never read as earlier than the authority said (a cutoff is compared against this).
 * A time that isn't on the calendar or the clock is refused, not shifted to the next day.
 */
function generalizedTime(node) {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(Buffer.from(want(node, 0x18, "the time").body).toString("latin1"));
  if (!m) throw new Error("a time that can't be read");
  const whole = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}`;
  const seconds = Date.parse(`${whole}Z`);
  if (!Number.isFinite(seconds) || new Date(seconds).toISOString().slice(0, 19) !== whole) throw new Error("a time that can't be read");
  const digits = m[7] ?? "";
  const ms = seconds + Number(digits.slice(0, 3).padEnd(3, "0")) + (/[1-9]/.test(digits.slice(3)) ? 1 : 0);
  return new Date(ms).toISOString().replace(/\.000Z$/, "Z");
}

// --- a certificate's extensions, where node:crypto doesn't tell enough ---------------------------------------------
const EXT = { keyUsage: "2.5.29.15", basicConstraints: "2.5.29.19", extKeyUsage: "2.5.29.37" };
/** A certificate's extensions from its DER: oid -> { critical, value } (value: what the extension's OCTET STRING holds). */
function extensionsOf(raw) {
  const tbs = kids(want(kids(want(read(raw), 0x30, "the certificate"))[0], 0x30, "the certificate's content"));
  const wrapped = tbs.find((x) => x.tag === 0xa3);
  const out = {};
  if (!wrapped) return out;
  for (const e of kids(want(kids(wrapped)[0], 0x30, "the extensions"))) {
    const parts = kids(want(e, 0x30, "an extension"));
    const oid = oidOf(parts[0]);
    if (Object.hasOwn(out, oid)) throw new Error("an extension that appears twice");
    out[oid] = { critical: parts.length === 3 && want(parts[1], 0x01, "an extension's critical flag").body[0] !== 0, value: want(parts.at(-1), 0x04, "an extension's value").body };
  }
  return out;
}
/** A critical extension this code doesn't act on: such a certificate isn't accepted (RFC 5280 4.2). */
const unknownCritical = (ext) => Object.entries(ext).find(([oid, e]) => e.critical && !Object.values(EXT).includes(oid))?.[0] ?? null;
/** One bit of a keyUsage extension, counted from 0 (digitalSignature) as RFC 5280 names them; null when there is none. */
function keyUsageBit(ext, bit) {
  if (!ext[EXT.keyUsage]) return null;
  // A BIT STRING: one byte counting the unused bits at the end, then the bits themselves, the first one highest.
  const bits = want(read(ext[EXT.keyUsage].value), 0x03, "the key usage").body;
  const byte = bits[1 + Math.floor(bit / 8)] ?? 0;
  return (byte & (0x80 >> (bit % 8))) !== 0;
}
/** basicConstraints: whether it is a CA, and how many CA certificates may follow it in a chain (null: no limit). */
function basicConstraints(ext) {
  if (!ext[EXT.basicConstraints]) return { ca: false, pathLen: null };
  const parts = kids(want(read(ext[EXT.basicConstraints].value), 0x30, "the basic constraints"));
  const len = parts.find((x) => x.tag === 0x02);
  return { ca: parts.some((x) => x.tag === 0x01 && x.body[0] !== 0), pathLen: len ? len.body.reduce((n, b) => n * 256 + b, 0) : null };
}
/** Why a certificate may not sign the next one down (`below` CA certificates already sit under it), or null. */
function issuerProblem(cert, below) {
  const ext = extensionsOf(cert.raw);
  const bc = basicConstraints(ext);
  if (!bc.ca) return "a certificate in its chain is not a CA certificate";
  if (keyUsageBit(ext, 5) === false) return "a certificate in its chain may not sign certificates";
  if (bc.pathLen !== null && below > bc.pathLen) return "its chain is longer than a certificate in it allows";
  return null;
}

// --- asking for one -------------------------------------------------------------------------------------------------
/** DER length octets. */
const lenOf = (n) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
const der = (tag, ...parts) => { const body = Buffer.concat(parts.map((p) => Buffer.from(p))); return Buffer.concat([Buffer.from([tag, ...lenOf(body.length)]), body]); };

/** A TimeStampReq for `data`: SHA-256 of it, a fresh nonce, and "send your certificates". */
export function timestampQuery(data, nonce = randomBytes(8)) {
  const n = Buffer.from(nonce);
  n[0] &= 0x7f;                                    // a positive INTEGER
  if (n[0] === 0) n[0] = 1;                        // and in its shortest form
  const sha256Alg = der(0x30, der(0x06, Buffer.from("608648016503040201", "hex")), der(0x05));
  return { query: new Uint8Array(der(0x30, der(0x02, [1]), der(0x30, sha256Alg, der(0x04, hash("sha256", data))), der(0x02, n), der(0x01, [0xff]))), nonce: new Uint8Array(n) };
}

/** The token inside a TimeStampResp, when the authority granted it; throws otherwise, with its status. */
export function tokenFromReply(reply) {
  const resp = want(read(reply instanceof Uint8Array ? reply : new Uint8Array(reply)), 0x30, "the reply");
  const [statusInfo, token] = kids(resp);
  const status = want(kids(want(statusInfo, 0x30, "the status"))[0], 0x02, "the status").body;
  const code = status.length === 1 ? status[0] : -1;
  if (code !== 0 && code !== 1) throw new Error(`the timestamp authority refused the request (status ${code})`);
  if (!token) throw new Error("the timestamp authority sent no token");
  return new Uint8Array(want(token, 0x30, "the token").raw);
}

/** A reply's body, read only as far as `max` bytes: an authority (or someone in the way) that sends more is cut off
 *  there, so a reply of any size costs what a token costs. */
async function bodyUpTo(response, max) {
  const tooLarge = async (reader) => { try { await (reader ?? response.body)?.cancel(); } catch { /* already closed */ } throw new Error("the timestamp authority's reply is too large"); };
  const declared = Number(response.headers?.get("content-length") ?? NaN);
  if (declared > max) await tooLarge(null);
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) await tooLarge(reader);
    parts.push(value);
  }
  return new Uint8Array(Buffer.concat(parts));
}

/**
 * Asks the authority at `url` to stamp `data`. Returns the token (DER). The reply is held to the request before it is
 * returned: it must cover these bytes and carry our nonce, so an old reply can't be passed off as this one. Whether its
 * signature chains to a trusted root is the caller's check (verifyToken), since only the caller knows the roots.
 */
export async function requestStamp(url, data, { fetcher = fetch, timeoutMs = 15_000 } = {}) {
  const u = new URL(url);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("the timestamp authority's address must be http or https");
  const { query, nonce } = timestampQuery(data);
  const r = await fetcher(u, { method: "POST", headers: { "content-type": "application/timestamp-query" }, body: query,
    redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
  if (r.status !== 200) throw new Error(`the timestamp authority answered ${r.status}`);
  const token = tokenFromReply(await bodyUpTo(r, MAX_TOKEN_BYTES));
  const info = tstInfo(token).info;
  if (!sameBytes(info.imprint, hash("sha256", data))) throw new Error("the timestamp authority stamped other bytes than the ones sent");
  if (!info.nonce || !sameBytes(info.nonce, nonce)) throw new Error("the timestamp authority's reply doesn't carry this request's nonce");
  return token;
}

// --- reading and checking one ---------------------------------------------------------------------------------------
/** The parts of a token: the TSTInfo (what was stamped and when), and what its signature needs. Throws when it can't
 *  be walked; verifyToken turns that into a reason. */
function tstInfo(token) {
  if (token.length > MAX_TOKEN_BYTES) throw new Error("too large to be a timestamp token");
  const [type, wrapped] = kids(want(read(token), 0x30, "the token"));
  if (oidOf(type) !== OID.signedData) throw new Error("not signed data");
  const sd = kids(want(kids(want(wrapped, 0xa0, "the signed data"))[0], 0x30, "the signed data"));
  const encap = kids(want(sd[2], 0x30, "the stamped content"));
  if (oidOf(encap[0]) !== OID.tstInfo) throw new Error("not a timestamp");
  const content = want(kids(want(encap[1], 0xa0, "the stamped content"))[0], 0x04, "the stamped content");
  const t = kids(want(read(content.body), 0x30, "the timestamp's content"));
  const imprint = kids(want(t[2], 0x30, "the stamped hash"));
  const info = {
    hash_alg: oidOf(kids(want(imprint[0], 0x30, "the hash's algorithm"))[0]),
    imprint: want(imprint[1], 0x04, "the stamped hash").body,
    serial: hexOf(want(t[3], 0x02, "the serial number").body),
    time: generalizedTime(t[4]),
    nonce: t.slice(5).find((x) => x.tag === 0x02)?.body ?? null,
  };
  const certs = sd.find((x) => x.tag === 0xa0);
  const signers = kids(want(sd[sd.length - 1], 0x31, "the signer"));
  if (signers.length !== 1) throw new Error("a timestamp has exactly one signer");
  return { info, content: content.body, certificates: certs ? kids(certs).filter((c) => c.tag === 0x30).map((c) => c.raw) : [], signer: kids(want(signers[0], 0x30, "the signer")) };
}

const validAt = (cert, ms) => { const from = Date.parse(cert.validFrom), to = Date.parse(cert.validTo); return Number.isFinite(from) && Number.isFinite(to) && from <= ms && ms <= to; };

/**
 * Checks a token over `data` against the trusted roots (DER certificates). Never throws.
 * ok: the token covers exactly these bytes (SHA-256), is signed by a timestamping certificate that was valid at the
 * stamped time, and that certificate chains, through certificates the token carries, to one of `roots`.
 * Returns { ok, time, authority, serial, problems }: `time` is the authority's time, "2026-12-05T03:42:04Z".
 */
export function verifyToken(token, data, roots) {
  const fail = (problem, extra = {}) => ({ ok: false, time: null, authority: null, serial: null, ...extra, problems: [problem] });
  let parsed;
  try { parsed = tstInfo(token instanceof Uint8Array ? token : new Uint8Array(token)); } catch (e) { return fail(`the timestamp can't be read: ${e.message}`); }
  const { info, content, certificates, signer } = parsed;
  const base = { time: info.time, serial: info.serial };
  try {
    if (info.hash_alg !== OID.sha256) return fail("the timestamp isn't over a SHA-256 hash", base);
    if (!sameBytes(info.imprint, hash("sha256", data))) return fail("the timestamp is over other bytes than these", base);
    // The signer's fields: version, who, digest algorithm, [0] signed attributes, signature algorithm, signature.
    const digestName = DIGESTS[oidOf(kids(want(signer[2], 0x30, "the digest algorithm"))[0])];
    if (!digestName) return fail("the timestamp uses a digest this doesn't accept", base);
    const attrs = want(signer[3], 0xa0, "the signed attributes");
    const sigAlg = oidOf(kids(want(signer[4], 0x30, "the signature algorithm"))[0]);
    if (!Object.hasOwn(SIGNATURES, sigAlg)) return fail(`the timestamp is signed in a way this doesn't support (${sigAlg})`, base);
    const signature = want(signer[5], 0x04, "the signature").body;
    const attr = {};
    for (const a of kids(attrs)) { const [id, values] = kids(want(a, 0x30, "an attribute")); attr[oidOf(id)] = kids(want(values, 0x31, "an attribute"))[0]; }
    if (!attr[OID.contentType] || oidOf(attr[OID.contentType]) !== OID.tstInfo) return fail("the timestamp's signature isn't over a timestamp", base);
    if (!attr[OID.messageDigest] || !sameBytes(want(attr[OID.messageDigest], 0x04, "the digest").body, hash(digestName, content))) {
      return fail("the timestamp's content isn't what its signature covers", base);
    }
    // What is signed is the attributes as a SET (tag 0x31), not as they sit in the SignerInfo ([0]).
    const signedBytes = Buffer.from(attrs.raw);
    signedBytes[0] = 0x31;
    const stampedAt = Date.parse(info.time);
    const carried = certificates.map((raw) => { try { return new X509Certificate(raw); } catch { return null; } }).filter(Boolean);
    const leaf = carried.find((c) => { try { return verifySignature(SIGNATURES[sigAlg] ?? digestName, signedBytes, c.publicKey, signature); } catch { return false; } });
    if (!leaf) return fail("the timestamp's signature doesn't match any certificate it carries", base);
    const authority = leaf.subject.split("\n").find((l) => l.startsWith("CN="))?.slice(3) ?? leaf.subject.replace(/\n/g, ", ");
    const known = { ...base, authority };
    // The token must name the certificate that signed it (RFC 3161 2.4.2), so another certificate with the same key can't stand in.
    const v2 = attr[OID.signingCertificateV2], v1 = attr[OID.signingCertificate];
    if (v2) {
      const id = kids(kids(kids(want(v2, 0x30, "the signer's certificate id"))[0])[0]);
      const alg = id[0].tag === 0x30 ? DIGESTS[oidOf(kids(id[0])[0])] : "sha256";
      const certHash = id.find((x) => x.tag === 0x04)?.body;
      if (!alg || !certHash || !sameBytes(certHash, hash(alg, leaf.raw))) return fail("the timestamp names another certificate than the one that signed it", known);
    } else if (v1) {
      const certHash = kids(kids(kids(want(v1, 0x30, "the signer's certificate id"))[0])[0]).find((x) => x.tag === 0x04)?.body;
      if (!certHash || !sameBytes(certHash, hash("sha1", leaf.raw))) return fail("the timestamp names another certificate than the one that signed it", known);
    } else return fail("the timestamp doesn't name the certificate that signed it", known);
    // The signer must be a timestamping certificate and nothing else (RFC 3161 2.3): its extended key usage is critical
    // and names timestamping alone. One that is also good for something else doesn't count as an authority's.
    const leafExt = extensionsOf(leaf.raw);
    const eku = leafExt[EXT.extKeyUsage];
    const purposes = eku ? kids(want(read(eku.value), 0x30, "the extended key usage")).map(oidOf) : [];
    if (!eku?.critical || purposes.length !== 1 || purposes[0] !== OID.timeStamping) return fail("the timestamp is signed by a certificate that isn't for timestamping alone", known);
    if (keyUsageBit(leafExt, 0) === false && keyUsageBit(leafExt, 1) === false) return fail("the timestamp is signed by a certificate that may not sign", known);
    if (unknownCritical(leafExt)) return fail("the timestamp's certificate carries a rule this can't check", known);
    if (!validAt(leaf, stampedAt)) return fail("the timestamp's certificate wasn't valid at the stamped time", known);
    // Up the chain, through certificates the token carries, to a root the caller trusts. A root is trusted by being in
    // `roots`, never by being in the token. Each certificate on the way must be one that may sign the next: a CA
    // certificate, allowed to sign certificates, with no more CA certificates under it than it permits.
    const trusted = (roots ?? []).map((raw) => { try { return new X509Certificate(raw); } catch { return null; } }).filter(Boolean);
    if (!trusted.length) return fail("no timestamp authority is trusted in the key list", known);
    const issuedBy = (c, issuer) => { try { return c.checkIssued(issuer) && c.verify(issuer.publicKey); } catch { return false; } };
    let at = leaf, broken = null;
    for (let below = 0; below < MAX_CHAIN && !broken; below++) {             // `below`: CA certificates already under the next issuer
      if (trusted.some((r) => r.fingerprint256 === at.fingerprint256)) return { ok: true, ...known, problems: [] };
      const root = trusted.find((r) => issuedBy(at, r) && validAt(r, stampedAt));
      if (root) {
        broken = issuerProblem(root, below);
        if (!broken) return { ok: true, ...known, problems: [] };
        break;
      }
      const up = carried.find((c) => c.fingerprint256 !== at.fingerprint256 && validAt(c, stampedAt) && issuedBy(at, c));
      if (!up) break;
      broken = issuerProblem(up, below) ?? (unknownCritical(extensionsOf(up.raw)) ? "a certificate in its chain carries a rule this can't check" : null);
      at = up;
    }
    return fail(broken ? `the timestamp's chain doesn't hold: ${broken}` : "the timestamp isn't from an authority the key list trusts", known);
  } catch (e) {
    return fail(`the timestamp can't be read: ${e.message}`, base);
  }
}

/** A root certificate as the key list carries it (base64 DER) -> the bytes verifyToken wants; and its SHA-256. */
export const rootBytes = (b64) => new Uint8Array(Buffer.from(String(b64), "base64"));
export const rootSha256 = (b64) => hexOf(hash("sha256", rootBytes(b64)));
