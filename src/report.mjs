// Build, sign and verify a Q-Shield proof report (GUIDE.md §3, ProofReport).
//
// What is signed, exactly, so anyone can check it with any library:
//   body    = the report without its "signatures" field
//   digest  = lowercase hex SHA-256 of the RFC 8785 canonical JSON of body (UTF-8)
//   message = the ASCII bytes "qshield-proof-report-v1:" + digest
// Ed25519 (RFC 8032) and one ML-DSA key (FIPS 204, empty context) each sign `message`. New keys are ML-DSA-87
// (CNSA 2.0 level, the bar our own audit holds customers to); reports signed with the older ML-DSA-65 key still verify.
// Verification uses the published keys (prove/KEYS.json), never keys inside the report.
//
// Signing randomness: Ed25519 is deterministic. ML-DSA signs in its hedged mode with 32 random bytes:
//   rnd = SHA-256("qshield-mldsa-hedge-v1" || 32 fresh CSPRNG bytes || 32 IBM Heron bytes)   when Heron bytes are given
//   rnd = 32 fresh CSPRNG bytes                                                             otherwise
// The CSPRNG part alone is full strength, so the Heron part can only add. The report says which, in
// `signing_entropy` (inside the signed body, so it cannot be changed after signing). Verification does not take
// rnd: any rnd verifies, so `signing_entropy` records where the randomness came from; it cannot be checked from
// the signature. With Heron bytes it also carries `qrng_commit`, their SHA-256: which 32 bytes they were is then
// fixed in the signed report without giving them away, and can be matched against the record the Dataplane publishes
// for the IBM job (qrngCheck below). That still says nothing about whether they were mixed in.

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import { canonicalize } from "./jcs.mjs";
import { requestStamp, rootBytes, verifyToken } from "./timestamp.mjs";

export const SCHEMA = "qshield/proof-report/v1";
export const KEYS_SCHEMA = "qshield/keys/v1";
export const MESSAGE_PREFIX = "qshield-proof-report-v1:";
/** What a NEW key file holds. */
export const ALGS = ["Ed25519", "ML-DSA-87"];
/** Post-quantum signature levels a report may carry (exactly one of them). */
export const PQ_ALGS = ["ML-DSA-87", "ML-DSA-65"];

const SCHEMES = {
  "Ed25519": {
    publicFromSeed: (seed) => ed25519.getPublicKey(seed),
    sign: (message, seed) => ed25519.sign(message, seed),
    verify: (sig, message, pub) => ed25519.verify(sig, message, pub),
  },
  "ML-DSA-65": {
    publicFromSeed: (seed) => ml_dsa65.keygen(seed).publicKey,
    sign: (message, seed, rnd) => ml_dsa65.sign(message, ml_dsa65.keygen(seed).secretKey, { extraEntropy: rnd }),
    verify: (sig, message, pub) => ml_dsa65.verify(sig, message, pub),
  },
  "ML-DSA-87": {
    publicFromSeed: (seed) => ml_dsa87.keygen(seed).publicKey,
    sign: (message, seed, rnd) => ml_dsa87.sign(message, ml_dsa87.keygen(seed).secretKey, { extraEntropy: rnd }),
    verify: (sig, message, pub) => ml_dsa87.verify(sig, message, pub),
  },
};

/** The algorithms a key file can sign with: Ed25519 + exactly one ML-DSA level. */
function keyFileAlgs(keyFile) {
  const algs = Object.keys(keyFile?.keys ?? {});
  const pq = algs.filter((a) => PQ_ALGS.includes(a));
  if (!algs.includes("Ed25519") || pq.length !== 1) throw new Error("a key file needs Ed25519 and exactly one of " + PQ_ALGS.join(", "));
  return ["Ed25519", pq[0]];
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const unb64 = (text) => new Uint8Array(Buffer.from(text, "base64"));

export function keyId(publicKey) {
  return bytesToHex(sha256(publicKey)).slice(0, 16).toUpperCase();
}

/** The digest and the exact bytes both keys sign. */
export function signedMessage(report) {
  const { signatures: _ignored, ...body } = report;
  const digest = bytesToHex(sha256(new TextEncoder().encode(canonicalize(body))));
  return { digest, message: new TextEncoder().encode(MESSAGE_PREFIX + digest) };
}

/** A new signing key file: one 32-byte seed per algorithm. Secret: never commit it. */
export function generateKeyFile(algs = ALGS) {
  const keys = {};
  for (const alg of algs) {
    const seed = randomBytes(32);
    const pub = SCHEMES[alg].publicFromSeed(seed);
    keys[alg] = { seed_b64: b64(seed), public_b64: b64(pub), key_id: keyId(pub) };
  }
  return { schema: "qshield/signing-key/v1", created_at: new Date().toISOString(), keys };
}

/** Throws unless every key's public_b64 and key_id match what its seed derives (a mismatched file signs reports
 *  that then fail verification). */
export function checkKeyFile(keyFile) {
  for (const alg of keyFileAlgs(keyFile)) {
    const k = keyFile.keys[alg];
    if (!k?.seed_b64) throw new Error(`key file has no ${alg} seed`);
    const pub = SCHEMES[alg].publicFromSeed(unb64(k.seed_b64));
    if (k.public_b64 !== b64(pub) || k.key_id !== keyId(pub)) {
      throw new Error(`key file's ${alg} public key or key id does not match its seed`);
    }
  }
}

/** The public half of a key file, in the published KEYS.json shape. */
export function publicKeys(keyFile) {
  return {
    schema: KEYS_SCHEMA,
    keys: keyFileAlgs(keyFile).map((alg) => ({ alg, key_id: keyFile.keys[alg].key_id, public_b64: keyFile.keys[alg].public_b64 })),
  };
}

/**
 * A report body. `provenance` is given only for results a customer collected on their own systems and uploaded (GUIDE.md,
 * ProofReport): a report of EpochCore's own scan has no such field at all, so every report built and signed before the
 * field existed canonicalizes, and verifies, exactly as it did.
 */
export function buildReport({ engagementId, profile, findings, audit, triage = null, migrations = [], generatedAt, provenance = null, shields = [], incidents = [], authorization = [] }) {
  if (!engagementId) throw new Error("engagementId is required");
  if (!Array.isArray(findings)) throw new Error("findings must be a list of Findings");
  if (!audit || typeof audit !== "object") throw new Error("audit is required (qshield audit findings.json)");
  const bad = provenance === null ? null : provenanceProblem(provenance);
  if (bad) throw new Error(`provenance: ${bad}`);
  if (!Array.isArray(shields)) throw new Error("shields must be a list");
  shields.forEach((s, i) => { const why = shieldProblem(s); if (why) throw new Error(`shields[${i}]: ${why}`); });
  if (!Array.isArray(incidents)) throw new Error("incidents must be a list");
  incidents.forEach((x, i) => { const why = incidentProblem(x); if (why) throw new Error(`incidents[${i}]: ${why}`); });
  if (!Array.isArray(authorization)) throw new Error("authorization must be a list");
  authorization.forEach((a, i) => { const why = authorizationProblem(a); if (why) throw new Error(`authorization[${i}]: ${why}`); });
  return {
    schema: SCHEMA,
    engagement_id: engagementId,
    generated_at: generatedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    profile,
    findings,
    audit,
    triage,
    migrations,
    ...(provenance === null ? {} : { provenance }),
    // Like provenance: absent unless there is one, so a report without front doors is byte for byte what it was.
    ...(shields.length === 0 ? {} : { shields }),
    ...(incidents.length === 0 ? {} : { incidents }),
    ...(authorization.length === 0 ? {} : { authorization }),
  };
}

/** Who authorized the scan of each scanned host, and how the company proved it runs the host's domain (GUIDE.md,
 *  ProofReport `authorization`; web/signer/src/sign.js authorizationFor). One record per host. Absent, like the fields
 *  above, from a report of uploaded results (nothing was scanned) and from every report signed before it existed.
 *  `consent.kind`: "own" (EpochCore's own host, from its estate file), "online" (a scan consent signed in the web app,
 *  sealed, named by its record id) or "paper" (a signed consent an EpochCore admin entered). */
export const AUTH_KINDS = ["own", "online", "paper"];
export const AUTH_FIELDS = ["host", "consent", "domain_proof"];
export const AUTH_CONSENT_FIELDS = ["kind", "text", "consent_id", "approved_by", "approved_at"];
export const AUTH_PROOF_FIELDS = ["method", "domain", "verified_at", "checked_at"];

/** Why an authorization record can't go in a report, or null. */
export function authorizationProblem(a) {
  const record = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const keys = (v, want) => record(v) && Object.keys(v).sort().join() === [...want].sort().join();
  const str = (v, max = 300) => typeof v === "string" && v.length > 0 && v.length <= max;
  if (!keys(a, AUTH_FIELDS)) return `needs exactly ${AUTH_FIELDS.join(", ")}`;
  if (!str(a.host, 253)) return "host must be a host name";
  const c = a.consent;
  if (!keys(c, AUTH_CONSENT_FIELDS)) return `consent needs exactly ${AUTH_CONSENT_FIELDS.join(", ")}`;
  if (!AUTH_KINDS.includes(c.kind)) return `consent.kind must be one of ${AUTH_KINDS.join(", ")}`;
  if (!str(c.text)) return "consent.text must say which consent";
  if (c.kind === "own" ? c.consent_id !== null || c.approved_by !== null || c.approved_at !== null || a.domain_proof !== null
    : !str(c.approved_by, 254) || !str(c.approved_at, 40) || (c.kind === "online" ? !/^sc_[0-9a-f]{24}$/.test(String(c.consent_id)) : c.consent_id !== null)) {
    return "an own host has no record, approver, date or domain proof; an online consent names its record; every other one names who approved it and when";
  }
  const p = a.domain_proof;
  if (p !== null && !(keys(p, AUTH_PROOF_FIELDS) && ["dns", "file"].includes(p.method) && str(p.domain, 253) && str(p.verified_at, 40) && str(p.checked_at, 40))) {
    return `domain_proof must be null or exactly ${AUTH_PROOF_FIELDS.join(", ")}, with method dns or file`;
  }
  return null;
}

/** A canary link that was opened (web/src/canary.js; GUIDE.md, ProofReport `incidents`): the connection it was planted
 *  in, the week that link belonged to, and how often and from how many addresses it was opened before the report was
 *  signed. It records that the link was opened. It never says by whom, or that traffic was decrypted. */
export const INCIDENT_FIELDS = ["asset", "week", "from", "to", "first_opened_at", "times_opened", "addresses"];

/** Why an incidents record can't go in a report, or null. */
export function incidentProblem(x) {
  const record = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  if (!record(x)) return "must be a record";
  if (Object.keys(x).sort().join() !== [...INCIDENT_FIELDS].sort().join()) return `needs exactly ${INCIDENT_FIELDS.join(", ")}`;
  if (!record(x.asset) || typeof x.asset.host !== "string" || !x.asset.host || !Number.isInteger(x.asset.port) || x.asset.port < 1 || x.asset.port > 65535) return "asset must be {host, port}";
  if (typeof x.week !== "string" || !/^\d{4}-W\d{2}$/.test(x.week)) return "week must look like 2026-W46";
  for (const k of ["from", "to"]) if (typeof x[k] !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(x[k])) return `${k} must be a date`;
  if (typeof x.first_opened_at !== "string" || !x.first_opened_at) return "first_opened_at must be a time";
  for (const k of ["times_opened", "addresses"]) if (!Number.isInteger(x[k]) || x[k] < 1) return `${k} must be a whole number, 1 or more`;
  return null;
}

/** A front door (frontdoor/README.md) the customer says stands in front of one scanned host, with what this scan read
 *  there (GUIDE.md, ProofReport `shields`). `declared` is the customer's statement; `scan_read` is the scan's evidence.
 *  Nothing reads the leg from the front door to the server behind it, so `inside_leg` is always a statement. */
export const SHIELD_MODES = ["hybrid", "pq-only"];
export const SHIELD_PROFILES = ["mid_market", "cnsa2"];
export const SHIELD_INSIDE = ["tls_verified", "tls_unverified", "plain"];
export const SHIELD_FIELDS = ["asset", "mode", "profile", "frontdoor_version", "inside_leg", "declared", "scan_read"];

/** Why a shields record can't go in a report, or null. */
export function shieldProblem(s) {
  const record = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  if (!record(s)) return "must be a record";
  if (Object.keys(s).sort().join() !== [...SHIELD_FIELDS].sort().join()) return `needs exactly ${SHIELD_FIELDS.join(", ")}`;
  if (!record(s.asset) || typeof s.asset.host !== "string" || !s.asset.host || !Number.isInteger(s.asset.port) || s.asset.port < 1 || s.asset.port > 65535) return "asset must be {host, port}";
  if (!SHIELD_MODES.includes(s.mode)) return `mode must be one of ${SHIELD_MODES.join(", ")}`;
  if (!SHIELD_PROFILES.includes(s.profile)) return `profile must be one of ${SHIELD_PROFILES.join(", ")}`;
  if (typeof s.frontdoor_version !== "string" || !/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(s.frontdoor_version)) return "frontdoor_version must look like 0.1.0";
  if (!SHIELD_INSIDE.includes(s.inside_leg)) return `inside_leg must be one of ${SHIELD_INSIDE.join(", ")}`;
  if (!record(s.declared) || typeof s.declared.by !== "string" || !s.declared.by || typeof s.declared.at !== "string" || !s.declared.at) return "declared must be {by, at}";
  const group = (g) => g === null || (typeof g === "string" && g.length > 0 && g.length <= 64);
  // classical_accepted came in with the probe's fourth hello (0.2.3); a record from before has no such key.
  const keys = record(s.scan_read) ? Object.keys(s.scan_read).sort().join() : "";
  if (!["cnsa2_group,negotiated_group", "classical_accepted,cnsa2_group,negotiated_group"].includes(keys)
    || !group(s.scan_read.negotiated_group) || !group(s.scan_read.cnsa2_group)
    || !(s.scan_read.classical_accepted === undefined || s.scan_read.classical_accepted === null || typeof s.scan_read.classical_accepted === "boolean")) {
    return "scan_read must be {negotiated_group, cnsa2_group}, each a group name or null, and may carry classical_accepted (true, false or null)";
  }
  return null;
}

/** Who collected a report's findings when EpochCore's scan server did not. The only value is "customer" (GUIDE.md). */
export const COLLECTED_BY = ["customer"];
export const PROVENANCE_FIELDS = ["collected_by", "org", "collector_versions", "source_commit", "file_sha256", "uploaded_by", "uploaded_at"];

/** Why a provenance record can't go in a report, or null. Every field is required; only source_commit may be null. */
export function provenanceProblem(p) {
  if (p === null || typeof p !== "object" || Array.isArray(p)) return "must be a record";
  if (Object.keys(p).sort().join() !== [...PROVENANCE_FIELDS].sort().join()) return `needs exactly ${PROVENANCE_FIELDS.join(", ")}`;
  if (!COLLECTED_BY.includes(p.collected_by)) return `collected_by must be one of ${COLLECTED_BY.join(", ")}`;
  for (const k of ["org", "uploaded_by", "uploaded_at"]) if (typeof p[k] !== "string" || !p[k].trim()) return `${k} must be a non-empty string`;
  if (typeof p.file_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(p.file_sha256)) return "file_sha256 must be 64 lowercase hex characters";
  if (!Array.isArray(p.collector_versions) || !p.collector_versions.every((v) => typeof v === "string" && v)) return "collector_versions must be a list of strings";
  if (p.source_commit !== null && (typeof p.source_commit !== "string" || !p.source_commit)) return "source_commit must be a non-empty string or null";
  return null;
}

export const HEDGE_LABEL = "qshield-mldsa-hedge-v1";

/** ML-DSA's 32 signing random bytes: fresh CSPRNG bytes, mixed with 32 Heron bytes when given. */
export function mlDsaRandomness(csprng, heron = null) {
  if (!(csprng instanceof Uint8Array) || csprng.length !== 32) throw new Error("csprng must be 32 bytes");
  if (!heron) return csprng;
  if (!(heron instanceof Uint8Array) || heron.length !== 32) throw new Error("Heron bytes must be 32 bytes");
  const label = new TextEncoder().encode(HEDGE_LABEL);
  const ikm = new Uint8Array(label.length + 64);
  ikm.set(label, 0); ikm.set(csprng, label.length); ikm.set(heron, label.length + 32);
  return sha256(ikm);
}

/** The commitment to the 32 Heron bytes a signature drew: their SHA-256, in hex. It fixes which bytes they were and
 *  gives nothing of them away; the CSPRNG half of the signing randomness is secret and full strength either way. */
export const qrngCommit = (bytes) => bytesToHex(sha256(bytes));

/**
 * Holds what a report says about its IBM Heron bytes against the record the Dataplane publishes for that job
 * (GET <dataplane>/pqc/qrng/jobs/<job id>.json: the job, the machine, when it was deposited, and the SHA-256 of each
 * of its 32-byte takes, written at deposit). ok when the record is that job's on that machine, agrees with itself,
 * was deposited before the report existed, holds the report's commitment as one of its takes, and that take has left
 * the pool. When the report existed is `stampedAt` when given: the time of a timestamp on one of its signatures that
 * checked out (verifyReport's stamped_at; the earlier of two), an outside authority's word. Without one it is the date
 * the report carries, which its signer sets, a moment before the draw: a job deposited in that moment would fail this
 * with nothing wrong. Returns { ok, job_id, take, deposited_at, report_time, report_time_from, problems }, where
 * report_time_from is "timestamp" or "report".
 * What ok shows: by EpochCore's own record of the job, the bytes this report drew were deposited before the report's
 * timestamp, or before the date the report carries when it has none. The record and its time are EpochCore's, and so
 * is that date; only a timestamp's time is somebody else's. What it doesn't show: that the bytes came from IBM's
 * machine (the job is in EpochCore's IBM account), or that they were mixed into the signature. A report signed before
 * the commitment existed has none to check. A check is only as good as where its record came from: the published
 * one, fetched from the Dataplane.
 */
export function qrngCheck(report, record, { stampedAt = null } = {}) {
  const se = report?.signing_entropy;
  const problems = [];
  const out = (extra = {}) => ({ ok: problems.length === 0, job_id: typeof se?.qrng_job_id === "string" ? se.qrng_job_id : null, take: null, deposited_at: null, report_time: null, report_time_from: null, ...extra, problems });
  if (!se || !Array.isArray(se.sources) || !se.sources.includes("ibm_heron")) { problems.push("this report doesn't say it drew IBM Heron bytes"); return out(); }
  if (typeof se.qrng_commit !== "string" || !/^[0-9a-f]{64}$/.test(se.qrng_commit)) { problems.push("this report carries no commitment to the bytes it drew; reports signed before the commitment existed have none"); return out(); }
  if (!record || typeof record !== "object" || !Array.isArray(record.take_sha256)) { problems.push("that isn't a job's record"); return out(); }
  if (record.job_id !== se.qrng_job_id) problems.push("the record is another job's, not the one this report names");
  if (record.backend !== se.qrng_backend) problems.push("the record names another machine than the report");
  // The record's own arithmetic: its takes are its bytes in 32s, one hash a take, and no more takes drawn than it has.
  if (!Number.isInteger(record.bytes) || record.bytes < 32 || record.takes !== Math.floor(record.bytes / 32) || record.take_sha256.length !== record.takes
    || !record.take_sha256.every((h) => typeof h === "string" && /^[0-9a-f]{64}$/.test(h))
    || !Number.isInteger(record.drawn_takes) || record.drawn_takes < 0 || record.drawn_takes > record.takes) problems.push("the record doesn't agree with itself");
  const stamped = stampedAt === null ? null : timeOf(stampedAt);
  const from = stamped === null ? "report" : "timestamp", when = stamped === null ? report.generated_at : stampedAt;
  const deposited = timeOf(record.deposited_at), existed = stamped ?? timeOf(report.generated_at);
  if (Number.isNaN(deposited) || Number.isNaN(existed)) problems.push("the record's time or the report's can't be read");
  else if (deposited > existed) problems.push(`the job was deposited ${record.deposited_at}, after ${from === "timestamp" ? "this report's signature was timestamped" : "the date this report carries"} (${when})`);
  const take = record.take_sha256.indexOf(se.qrng_commit);
  if (take < 0) problems.push("the bytes this report says it drew are not one of that job's takes");
  else if (!Number.isInteger(record.drawn_takes) || take >= record.drawn_takes) problems.push("by the record, that take has not left the pool");
  return out({ take: take < 0 ? null : take, deposited_at: typeof record.deposited_at === "string" ? record.deposited_at : null,
    report_time: typeof when === "string" ? when : null, report_time_from: from });
}

/** Sign both ways. `qrng` (optional): { bytes: 32 Heron bytes, job_id, backend } from the Dataplane's draw. */
export function signReport(report, keyFile, { qrng = null, csprng = randomBytes(32) } = {}) {
  if (qrng && !(qrng.bytes instanceof Uint8Array && qrng.bytes.length === 32)) {
    throw new Error("Heron provenance needs the 32 Heron bytes");
  }
  if (qrng && !(typeof qrng.job_id === "string" && qrng.job_id && typeof qrng.backend === "string" && qrng.backend)) {
    throw new Error("Heron bytes need their IBM job id and backend");
  }
  const algs = keyFileAlgs(keyFile);
  const { signatures: _old, signing_entropy: _oldEntropy, ...rest } = report;
  const body = {
    ...rest,
    signing_entropy: qrng
      ? { applies_to: algs[1], sources: ["csprng", "ibm_heron"], qrng_job_id: qrng.job_id, qrng_backend: qrng.backend, qrng_commit: qrngCommit(qrng.bytes) }
      : { applies_to: algs[1], sources: ["csprng"] },
  };
  const { message } = signedMessage(body);
  return { ...body, signatures: signMessage(message, keyFile, mlDsaRandomness(csprng, qrng ? qrng.bytes : null)) };
}

/** Both keys of a key file sign `message` (bytes); ML-DSA in its hedged mode with `rnd`. Shared by the report and by
 *  release.mjs, whose statement has its own prefix: the message passed in must already carry its type's prefix. */
export function signMessage(message, keyFile, rnd = randomBytes(32)) {
  return keyFileAlgs(keyFile).map((alg) => {
    const seed = unb64(keyFile.keys[alg].seed_b64);
    return { alg, key_id: keyFile.keys[alg].key_id, sig_b64: b64(SCHEMES[alg].sign(message, seed, rnd)) };
  });
}

/** Problems with the signature list itself: exactly one Ed25519 and exactly one ML-DSA (65 or 87), nothing else. */
function signatureListProblems(signatures) {
  if (!Array.isArray(signatures)) return ["signatures is not a list"];
  const problems = [];
  const ed = signatures.filter((s) => s?.alg === "Ed25519").length, pq = signatures.filter((s) => PQ_ALGS.includes(s?.alg)).length;
  if (ed > 1) problems.push(`${ed} Ed25519 signatures; exactly one allowed`);
  if (pq > 1) problems.push(`${pq} ML-DSA signatures; exactly one allowed`);
  const unexpected = signatures.filter((s) => s?.alg !== "Ed25519" && !PQ_ALGS.includes(s?.alg)).map((s) => String(s?.alg));
  if (unexpected.length) problems.push(`unexpected signatures: ${unexpected.join(", ")}`);
  return problems;
}

/** The two algorithms this report must carry: Ed25519 + the ML-DSA level it was signed with (null if it has none). */
function requiredAlgs(signatures) {
  const pq = (Array.isArray(signatures) ? signatures : []).find((s) => PQ_ALGS.includes(s?.alg));
  return ["Ed25519", pq ? pq.alg : null];
}
const MISSING_PQ = "ML-DSA signature missing (needs " + PQ_ALGS.join(" or ") + ")";

const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** A time as the reports and the key list write it (UTC, "2026-11-03T15:29:00Z"), in ms; NaN for anything else, and
 *  for a time that isn't on the calendar or the clock: the engine reads "2026-02-31" as March 3 and "24:00" as the next
 *  day, and a key's cutoff must never move. */
const timeOf = (v) => {
  if (typeof v !== "string" || !TIME.test(v)) return NaN;
  const ms = Date.parse(v);
  return Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 19) !== v.slice(0, 19) ? NaN : ms;
};

/** The key list's one entry for a key, or why there isn't exactly one. Two entries for one key could say different
 *  things about it (one revoked, one not) and whichever came first would win, so a key listed twice verifies nothing. */
export function publishedKey(published, alg, keyId) {
  const found = (Array.isArray(published?.keys) ? published.keys : []).filter((k) => k?.alg === alg && k?.key_id === keyId);
  if (found.length === 1) return { key: found[0], problem: null };
  return { key: null, problem: found.length ? "listed more than once" : "not published" };
}

/** What a key can be for. A report and a release are signed under different prefixes, so one's signature never passes
 *  for the other's; `use` in the key list goes further and says which of the two a key signs at all. */
export const KEY_USES = ["report", "release"];

/**
 * What the published key list (KEYS.json) says about one key beyond the key itself. Every field is optional, and a key
 * with none of them is in use with no limits, as every key was before these fields existed.
 *   signs_from       the key signed nothing before this time
 *   retired_at       the key signed nothing after this time; it stays published so what it signed before keeps verifying
 *   stamps_from      from this time on, every signature this key makes carries a timestamp from an authority the list
 *                    pins (timestamp_authorities). A signature dated later with no timestamp fails
 *   signed_only      for a key that is retired or stamps what it signs: the digests of everything it signed before
 *                    stamps_from, or of everything it ever signed when it has no stamps_from. A list that can't grow
 *                    once the key is retired or stamping. Nothing else verifies under the key, whatever date it
 *                    carries, unless it carries a timestamp from stamps_from on. A timestamp from before then, or under
 *                    a key with no stamps_from, does not stand in for the list: an authority's stamp says when a
 *                    signature existed, not who made it, and a copied key can be stamped like any other
 *   revoked_at, revoked_reason   nothing this key signed is trusted any more
 *   use              what the key signs: ["report"], ["release"] or both. Without it, both, as every key did before
 *                    reports and releases could have keys of their own. A release under a key for reports only fails
 *   also_signed      for a key with a `use`: the digests of what it signed outside that use before the split (the
 *                    releases a key signed while it was still the one key for everything). They keep verifying;
 *                    nothing else outside its use does
 * `problem` is set when a field is there and can't be read, a null included. Such a key verifies nothing: a damaged
 * list must never read as "no limits".
 * `status` is where the key stands at `now`: "in use", "not yet in use" (its signs_from is still ahead), "retired" (its
 * retired_at has passed), "revoked", or "unreadable". The limits themselves are held against a signature's own time
 * (checkSignatures), whatever the clock says.
 */
export function keyStatus(key, now = Date.now()) {
  const out = { status: "in use", signs_from: null, stamps_from: null, retired_at: null, revoked_at: null, revoked_reason: null, signed_only: null, use: null, also_signed: null, problem: null };
  const bad = (problem) => ({ ...out, status: "unreadable", problem });
  for (const k of ["signs_from", "stamps_from", "retired_at", "revoked_at"]) {
    if (key?.[k] === undefined) continue;
    if (Number.isNaN(timeOf(key[k]))) return bad(`${k} isn't a time`);
    out[k] = key[k];
  }
  if (out.signs_from && out.retired_at && timeOf(out.signs_from) > timeOf(out.retired_at)) return bad("retired_at is before signs_from");
  // Stamping that starts after the key retired would ask for a timestamp on nothing: a slip in the list, not a rule.
  if (out.stamps_from && out.retired_at && timeOf(out.stamps_from) > timeOf(out.retired_at)) return bad("stamps_from is after retired_at");
  if (key?.signed_only !== undefined) {
    if (!Array.isArray(key.signed_only) || !key.signed_only.every((d) => typeof d === "string" && /^[0-9a-f]{64}$/.test(d))) return bad("signed_only isn't a list of digests");
    if (!out.retired_at && !out.stamps_from) return bad("signed_only is only for a key that is retired or stamps what it signs");
    out.signed_only = key.signed_only;
  }
  if (key?.revoked_reason !== undefined) {
    if (typeof key.revoked_reason !== "string" || !out.revoked_at) return bad("revoked_reason needs revoked_at and must be text");
    out.revoked_reason = key.revoked_reason;
  }
  if (key?.use !== undefined) {
    if (!Array.isArray(key.use) || !key.use.length || new Set(key.use).size !== key.use.length || !key.use.every((u) => KEY_USES.includes(u))) return bad("use isn't a list of what the key signs");
    out.use = key.use;
  }
  if (key?.also_signed !== undefined) {
    if (!Array.isArray(key.also_signed) || !key.also_signed.every((d) => typeof d === "string" && /^[0-9a-f]{64}$/.test(d))) return bad("also_signed isn't a list of digests");
    if (!out.use) return bad("also_signed is only for a key with a use");
    out.also_signed = key.also_signed;
  }
  if (out.revoked_at) out.status = "revoked";
  else if (out.retired_at && timeOf(out.retired_at) <= now) out.status = "retired";
  else if (out.signs_from && timeOf(out.signs_from) > now) out.status = "not yet in use";
  return out;
}

/** Check every required signature against the published keys. ok only if all pass. */
export function verifyReport(report, published) {
  const { digest, message } = signedMessage(report);
  const { problems, results } = checkSignatures(report.signatures, message, published, "this report", { signedAt: report?.generated_at, digest, kind: "report" });
  const schemaOk = report.schema === SCHEMA && published.schema === KEYS_SCHEMA;
  return {
    ok: schemaOk && problems.length === 0 && results.every((r) => r.ok),
    schema_ok: schemaOk,
    problems,
    digest,
    results,
  };
}

/** The timestamp authorities the key list pins: each a name, where to ask it, and its root certificate (base64 DER).
 *  A token is trusted only when it chains to one of these roots. Entries that can't be read are left out, so a damaged
 *  entry trusts nothing. */
export function timestampAuthorities(published) {
  const list = Array.isArray(published?.timestamp_authorities) ? published.timestamp_authorities : [];
  return list.filter((a) => a && typeof a.name === "string" && a.name && typeof a.url === "string" && /^https?:\/\//.test(a.url)
    && typeof a.root_b64 === "string" && /^[A-Za-z0-9+/]+=*$/.test(a.root_b64))
    .map((a) => ({ name: a.name, url: a.url, root: rootBytes(a.root_b64) }));
}

/** Whether the key list says that something signed at `at` by one of these signatures' keys must carry a timestamp
 *  (keyStatus stamps_from). What signs asks this before it spends anything it can't have back, so it can see that an
 *  authority answers first. */
export function stampRequired(signatures, published, at) {
  const when = timeOf(at);
  return (Array.isArray(signatures) ? signatures : []).some((s) => {
    const { key } = publishedKey(published, s?.alg, s?.key_id);
    const from = key ? timeOf(keyStatus(key).stamps_from) : NaN;
    return !Number.isNaN(when) && !Number.isNaN(from) && when >= from;
  });
}

/**
 * Has each signature stamped by one of the key list's authorities (timestamp.mjs): the token goes on the signature's
 * own entry as `timestamp: {authority, token_b64}`, outside the signed body, so the digest and both signatures are
 * what they were, and a verifier from before this field reads the signatures as it always did. `authority` is the
 * list's name for the authority whose pinned root the token chains to (the one that was asked, unless its address
 * answered with another listed authority's token), a label for a reader; who signed a token is read from the token.
 * Each token is checked against the pinned roots before it is kept. Authorities are tried in the list's order, one
 * request at a time. Throws when none of them stamps a signature: the caller decides whether that stops the signing.
 * What an authority is sent: the SHA-256 of a signature's bytes and a nonce. Nothing of the report.
 */
export async function stampSignatures(signed, published, { fetcher = fetch, timeoutMs = 15_000 } = {}) {
  const authorities = timestampAuthorities(published);
  if (!authorities.length) throw new Error("the key list names no timestamp authority");
  const roots = authorities.map((a) => a.root);
  const signatures = [];
  for (const sig of signed.signatures) {
    const bytes = unb64(sig.sig_b64);
    let stamp = null;
    const why = [];
    for (const a of authorities) {
      try {
        const token = await requestStamp(a.url, bytes, { fetcher, timeoutMs });
        const from = [a, ...authorities].find((x) => verifyToken(token, bytes, [x.root]).ok);
        if (!from) throw new Error(verifyToken(token, bytes, roots).problems.join("; "));
        stamp = { authority: from.name, token_b64: b64(token) };
        break;
      } catch (e) { why.push(`${a.name}: ${e.message}`); }
    }
    if (!stamp) throw new Error(`no timestamp authority stamped the ${sig.alg} signature (${why.join("; ")})`);
    signatures.push({ ...sig, timestamp: stamp });
  }
  return { ...signed, signatures };
}

/** A signature list over `message` against the published keys, by the report's rules: exactly one Ed25519 and one
 *  ML-DSA, each by a published key, and each key held to what the list says about it (keyStatus): a revoked key
 *  verifies nothing, and a key verifies only what is dated inside the time it signed in. A signature's timestamp, when
 *  it carries one, must check out against the list's authorities, and its time is then the one held against the key's
 *  retirement: the authority's, not the signer's own. `signedAt` is the signed thing's own time, `digest` its digest
 *  and `kind` what it is ("report" or "release"), held against what its key is for. Shared with release.mjs; `what`
 *  names the signed thing in a failure reason. */
export function checkSignatures(signatures, message, published, what = "this report", { signedAt = null, digest = null, kind = null } = {}) {
  const problems = signatureListProblems(signatures);
  const results = requiredAlgs(signatures).map((alg) => {
    if (alg === null) return { alg: null, family: "ML-DSA", ok: false, reason: MISSING_PQ };
    const sig = (Array.isArray(signatures) ? signatures : []).find((s) => s?.alg === alg);
    if (!sig) return { alg, ok: false, reason: "signature missing" };
    const { key, problem } = publishedKey(published, alg, sig.key_id);
    if (problem === "not published") return { alg, key_id: sig.key_id, ok: false, reason: "signed by a key that is not published" };
    if (problem) return { alg, key_id: sig.key_id, ok: false, key_status: "unreadable", reason: `the published key list has this key ${problem}, so nothing is trusted under it` };
    const st = keyStatus(key);
    const fail = (reason) => ({ alg, key_id: sig.key_id, ok: false, key_status: st.status, reason });
    if (st.problem) return fail(`the published key list can't be read for this key (${st.problem})`);
    if (st.status === "revoked") return fail(`signed by a key EpochCore revoked on ${st.revoked_at}${st.revoked_reason ? ` (${st.revoked_reason})` : ""}`);
    let ok = false;
    try {
      ok = SCHEMES[alg].verify(unb64(sig.sig_b64), message, unb64(key.public_b64));
    } catch {
      ok = false;
    }
    if (!ok) return fail(`signature does not match ${what}`);
    // The signature is the key's. Is this a kind of thing the key signs? A check that doesn't say what kind of thing
    // it holds passes nothing under a key that has a use, whatever the digest. What a key signed outside its use
    // before the key list split the two (also_signed) keeps verifying; nothing else outside it does.
    if (st.use) {
      if (!KEY_USES.includes(kind)) return fail(`${what} can't be held to what its key is for: the check wasn't told what kind of thing it is`);
      if (!st.use.includes(kind) && !(st.also_signed ?? []).includes(digest)) {
        return fail(`${what} is signed by a key EpochCore uses only for ${st.use.map((u) => `${u}s`).join(" and ")}${st.also_signed ? `, and it is not among the ${st.also_signed.length} other things that key signed before then` : ""}`);
      }
    }
    // A timestamp on the signature: an outside authority's word that these signature bytes existed at its time. One
    // that doesn't check out against the list's authorities counts as none, and the result says why. That fails the
    // signature exactly where a timestamp is needed (below): a key that stamps everything, or a retired key's cutoff.
    // Under a key in use that needs none, a token nobody can vouch for changes nothing: the signature is still the key's.
    let stamp = null, noStamp = null;
    if (sig.timestamp !== undefined) {
      const t = sig.timestamp;
      const v = t && typeof t === "object" && typeof t.token_b64 === "string"
        ? verifyToken(unb64(t.token_b64), unb64(sig.sig_b64), timestampAuthorities(published).map((a) => a.root)) : { ok: false, problems: ["the timestamp can't be read"] };
      if (v.ok) stamp = v; else noStamp = v.problems.join("; ");
    }
    // The signature is the key's. Is it one the key could have made? Its time must fall where the key signed.
    if (st.signs_from || st.retired_at || st.stamps_from) {
      const at = timeOf(signedAt);
      if (Number.isNaN(at)) return fail(`${what} carries no time to hold against its key's dates`);
      if (st.signs_from && at < timeOf(st.signs_from)) return fail(`${what} is dated ${signedAt}, before this key was first used (${st.signs_from})`);
      // An authority that saw the signature before the key's first day: whatever date the thing carries, the key didn't sign it in its time.
      if (st.signs_from && stamp && timeOf(stamp.time) < timeOf(st.signs_from)) return fail(`${what} was stamped ${stamp.time}, before this key was first used (${st.signs_from})`);
      if (st.stamps_from && !stamp && at >= timeOf(st.stamps_from)) {
        return fail(`${what} is dated ${signedAt} and carries no timestamp that checks out${noStamp ? ` (${noStamp})` : ""}; everything this key signed from ${st.stamps_from} on carries one`);
      }
      // Against the key's retirement, the authority's time counts when there is one: the signer's own date is only its word.
      if (st.retired_at && stamp && timeOf(stamp.time) > timeOf(st.retired_at)) return fail(`${what} was stamped ${stamp.time}, after EpochCore retired this key (${st.retired_at})`);
      if (st.retired_at && !stamp && at > timeOf(st.retired_at)) return fail(`${what} is dated ${signedAt}, after EpochCore retired this key (${st.retired_at})`);
    }
    // A closed list names everything the key signed before it stamped everything it signs, or everything it ever
    // signed. A timestamp stands in for the list only from stamps_from on: one from before then, or under a key that
    // never had to carry one, shows when the signature existed and nothing about who made it.
    if (st.signed_only && !st.signed_only.includes(digest)) {
      const n = st.signed_only.length;
      if (!st.stamps_from) return fail(`${what} is not among the ${n} that this key signed`);
      if (!stamp) return fail(`${what} carries no timestamp, and is not among the ${n} this key signed before it stamped everything`);
      if (timeOf(stamp.time) < timeOf(st.stamps_from)) {
        return fail(`${what} was stamped ${stamp.time}, before this key stamped everything it signs (${st.stamps_from}), and is not among the ${n} it signed before then`);
      }
    }
    return { alg, key_id: sig.key_id, ok: true, key_status: st.status, ...(st.status === "retired" ? { key_retired_at: st.retired_at } : {}),
      ...(stamp ? { stamped_at: stamp.time, stamped_by: stamp.authority } : {}), ...(noStamp ? { stamp_problem: noStamp } : {}), reason: "valid" };
  });
  return { problems, results };
}

// DER SubjectPublicKeyInfo prefixes, so OpenSSL (3.5+) can verify without this code.
const SPKI_PREFIX = {
  "Ed25519": "302a300506032b6570032100",
  "ML-DSA-65": "308207b2300b0609608648016503040312038207a100",
  "ML-DSA-87": "30820a32300b060960864801650304031303820a2100",
};

/** Files an auditor needs to verify with the openssl command line. OpenSSL checks the signatures and nothing else: it
 *  knows nothing of what the key list says about a key (its dates, a revocation, the closed list of a retired key).
 *  So the files are made only for a report that passes all of that here, and the instructions say where a key's
 *  state is published. `stamp_files` and `stamp_commands` are the same for the signatures' timestamps
 *  (opensslStampFiles), kept apart from `files`: the PDF's appendix prints every one of `files` to paste, and a token
 *  is several thousand bytes. */
export function opensslBundle(report, published) {
  const { digest, message } = signedMessage(report);
  const { files, commands } = opensslKeyFiles(report.signatures, published);
  const v = verifyReport(report, published);
  if (!v.ok) throw new Error(`cannot export: this report does not verify against the key list (${notOkReasons(v)})`);
  return { digest, files: { "message.bin": message, ...files }, commands, ...opensslStampFiles(report.signatures, published) };
}

const pem = (derBytes) => `-----BEGIN CERTIFICATE-----\n${b64(derBytes).match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;

/** Each signature's timestamp token as a file (`<alg>.tsr`), the key list's authority roots as one PEM file, and the
 *  openssl command that checks a token against the signature's own file (`<alg>.sig`, from opensslKeyFiles). Only a
 *  token that checks out against the key list is written: a file here is one this code vouches for. */
export function opensslStampFiles(signatures, published) {
  const authorities = timestampAuthorities(published);
  const roots = authorities.map((a) => a.root);
  const stamp_files = {}, stamp_commands = [];
  for (const sig of Array.isArray(signatures) ? signatures : []) {
    if (!Object.hasOwn(SCHEMES, sig?.alg) || typeof sig.sig_b64 !== "string" || typeof sig.timestamp?.token_b64 !== "string") continue;
    const token = unb64(sig.timestamp.token_b64);
    if (!verifyToken(token, unb64(sig.sig_b64), roots).ok) continue;
    const name = sig.alg.toLowerCase();
    stamp_files[`${name}.tsr`] = token;
    stamp_commands.push(`openssl ts -verify -data ${name}.sig -in ${name}.tsr -token_in -CAfile tsa-roots.pem`);
  }
  if (stamp_commands.length) stamp_files["tsa-roots.pem"] = new TextEncoder().encode(authorities.map((a) => pem(a.root)).join(""));
  return { stamp_files, stamp_commands };
}

/** Why a verification result is not ok, in one line. Shared with release.mjs. */
export const notOkReasons = (v) => [...v.problems, ...v.results.filter((r) => !r.ok).map((r) => r.reason)].join("; ") || "its schema or the key list's is not recognised";

/** Each signature and its published key as DER files, and the openssl command that checks the pair against
 *  message.bin. Shared with release.mjs. */
export function opensslKeyFiles(signatures, published) {
  const files = {};
  const commands = [];
  const problems = signatureListProblems(signatures);
  if (problems.length) throw new Error(`cannot export: ${problems.join("; ")}`);
  for (const alg of requiredAlgs(signatures)) {
    if (alg === null) throw new Error(`cannot export: ${MISSING_PQ}`);
    const sig = signatures.find((s) => s.alg === alg);
    if (!sig) throw new Error(`cannot export: no ${alg} signature`);
    const { key, problem } = publishedKey(published, alg, sig.key_id);
    if (!key) throw new Error(`cannot export: ${alg} key ${sig.key_id} is ${problem}`);
    const name = alg.toLowerCase();
    files[`${name}.pub.der`] = Buffer.concat([Buffer.from(SPKI_PREFIX[alg], "hex"), Buffer.from(key.public_b64, "base64")]);
    files[`${name}.sig`] = Buffer.from(sig.sig_b64, "base64");
    commands.push(
      `openssl pkeyutl -verify -pubin -keyform DER -inkey ${name}.pub.der -rawin -in message.bin -sigfile ${name}.sig`,
    );
  }
  return { files, commands };
}

/** The text of VERIFY.txt, one entry per line: shared by `export-openssl` and the PDF appendix so they cannot drift. */
export function verifyInstructions(bundle) {
  return [
    `digest (SHA-256 of the RFC 8785 canonical report without "signatures"): ${bundle.digest}`,
    `message.bin is "qshield-proof-report-v1:" followed by that digest.`,
    "Run in this folder; each line must print \"Signature Verified Successfully\":",
    ...bundle.commands,
    ...(bundle.stamp_commands?.length ? [
      "",
      "Each signature also carries a timestamp (RFC 3161): an outside authority's signed record that the signature existed at its time.",
      "tsa-roots.pem holds the authorities' root certificates, as EpochCore's published key list names them. Each line must print \"Verification: OK\":",
      ...bundle.stamp_commands,
      `To read the time in a token: openssl ts -reply -in ${Object.keys(bundle.stamp_files).find((n) => n.endsWith(".tsr"))} -token_in -text`,
    ] : []),
    `OpenSSL checks the signatures${bundle.stamp_commands?.length ? " and their timestamps" : ""} and nothing else. Whether EpochCore has since retired or revoked a key is in its published key list: https://epochcoreqcs.com/qshield-keys`,
    "",
  ];
}
