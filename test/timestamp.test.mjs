// RFC 3161 timestamps (src/timestamp.mjs). Two kinds of evidence: tokens from two real, public timestamp authorities
// (test/fixtures/timestamps.json, made by test/make-timestamp-fixture.mjs, each also checked there with the openssl
// command line), and tokens from an authority made when the tests run (test/tsa.mjs, signed by `openssl ts`). What must
// hold: a token is good only for the exact bytes it stamped, only when its signature chains to a root the caller
// pins, and any change to it breaks it; and a reply is taken only when it answers the request that was sent.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { keyStatus, opensslBundle, timestampAuthorities, verifyReport } from "../src/report.mjs";
import { requestStamp, rootBytes, rootSha256, timestampQuery, tokenFromReply, verifyToken } from "../src/timestamp.mjs";
import { available, testAuthority } from "./tsa.mjs";

const fixture = JSON.parse(readFileSync(new URL("./fixtures/timestamps.json", import.meta.url), "utf8"));
const data = new TextEncoder().encode(fixture.text);
const [digicert, sectigo] = fixture.authorities;
const token = (a) => new Uint8Array(Buffer.from(a.token_b64, "base64"));
const noOpenssl = !available && "the openssl command isn't here";

test("tokens from two real timestamp authorities verify against their pinned roots, and give the authority's time", () => {
  for (const a of fixture.authorities) {
    const v = verifyToken(token(a), data, [rootBytes(a.root_b64)]);
    assert.deepEqual([v.ok, v.time, v.authority, v.problems], [true, a.time, a.authority, []], a.name);
    assert.match(v.time, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    assert.match(v.serial, /^[0-9a-f]+$/);
  }
  assert.equal(rootSha256(digicert.root_b64), createHash("sha256").update(Buffer.from(digicert.root_b64, "base64")).digest("hex"));
});

// The published list itself (John, 2026-12-05): it names DigiCert's and Sectigo's public timestamp services, each with
// its root pinned. The roots are held here to the real tokens in the fixture, so what is published is what vouches for
// each authority's own signing. No key is yet held to carrying a timestamp (no stamps_from): a signature is stamped
// when an authority answers, and one without a stamp still verifies.
test("the published keys name DigiCert and Sectigo, and each pinned root vouches for that authority's real token and not the other's", () => {
  const published = JSON.parse(readFileSync(new URL("../KEYS.json", import.meta.url), "utf8"));
  const named = timestampAuthorities(published);
  assert.deepEqual(named.map((a) => [a.name, a.url, createHash("sha256").update(a.root).digest("hex").toUpperCase()]), [
    ["DigiCert", "http://timestamp.digicert.com", "552F7BDCF1A7AF9E6CE672017F4F12ABF77240C78E761AC203D1D9D20AC89988"],
    ["Sectigo", "http://timestamp.sectigo.com", "E793C9B02FD8AA13E21C31228ACCB08119643B749C898964B1746D46C3D4CBD2"],
  ]);
  for (const [i, real] of fixture.authorities.entries()) {
    const v = verifyToken(token(real), data, [named[i].root]);
    assert.deepEqual([v.ok, v.time, v.authority], [true, real.time, real.authority], real.name);
    assert.equal(verifyToken(token(real), data, [named[1 - i].root]).ok, false, `${real.name} under the other root`);
  }
  assert.deepEqual(published.keys.map((k) => keyStatus(k).stamps_from), [null, null, null, null]);
});

test("a real token is good only for the bytes it stamped, and only under a root that was pinned for it", () => {
  const other = new TextEncoder().encode(fixture.text + " ");
  assert.deepEqual(verifyToken(token(digicert), other, [rootBytes(digicert.root_b64)]).problems, ["the timestamp is over other bytes than these"]);
  // the other authority's root: a real, valid root, but not this token's
  const wrong = verifyToken(token(digicert), data, [rootBytes(sectigo.root_b64)]);
  assert.deepEqual([wrong.ok, wrong.problems], [false, ["the timestamp isn't from an authority the key list trusts"]]);
  assert.equal(wrong.authority, digicert.authority);                                  // who signed it is still told
  assert.equal(verifyToken(token(sectigo), data, [rootBytes(digicert.root_b64), rootBytes(sectigo.root_b64)]).ok, true);   // one of several pinned roots
  assert.deepEqual(verifyToken(token(digicert), data, []).problems, ["no timestamp authority is trusted in the key list"]);
  assert.deepEqual(verifyToken(token(digicert), data, [new Uint8Array([1, 2, 3])]).problems, ["no timestamp authority is trusted in the key list"]);
});

test("any change to a real token breaks it: its time, its signature, its length", () => {
  const good = token(digicert), roots = [rootBytes(digicert.root_b64)];
  // the stamped time is in the token as text: "20261205..." Change one digit of the year and the signature no longer covers it.
  const at = Buffer.from(good).indexOf(Buffer.from(digicert.time.replace(/[-:TZ]/g, "").slice(0, 8), "latin1"));
  assert.ok(at > 0);
  const redated = new Uint8Array(good);
  redated[at + 3] = "5".charCodeAt(0);                                                 // 2026 -> 2025
  assert.deepEqual(verifyToken(redated, data, roots).problems, ["the timestamp's content isn't what its signature covers"]);
  const flipped = new Uint8Array(good);
  flipped[flipped.length - 20] ^= 1;                                                  // inside the signature, at the end of the token
  assert.equal(verifyToken(flipped, data, roots).ok, false);
  assert.match(verifyToken(good.subarray(0, good.length - 1), data, roots).problems[0], /^the timestamp can't be read: /);
  assert.match(verifyToken(new Uint8Array(0), data, roots).problems[0], /^the timestamp can't be read: /);
  assert.match(verifyToken(new TextEncoder().encode("not a token at all"), data, roots).problems[0], /^the timestamp can't be read: /);
});

// The fixture's one report: signed with a throwaway key when the fixture was made, its signatures stamped by a real
// authority at that moment. The stamp's time is fixed, so a key list's dates can be set on either side of it and
// checked today, the way a verifier meets a report months after its key was retired.
test("a real report, really stamped: held to its key's dates by the authority's time, whatever today's date is", () => {
  const { report, keys } = fixture.stamped_report;
  const marked = (marks) => ({ ...keys, keys: keys.keys.map((k) => ({ ...k, ...marks })) });
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const v = verifyReport(report, keys);
  assert.equal(v.ok, true);
  assert.deepEqual(v.results.map((r) => [r.key_status, r.stamped_by]), Array(2).fill(["in use", digicert.authority]));
  const stamped = v.results.map((r) => Date.parse(r.stamped_at));
  assert.ok(stamped.every((ms) => ms >= Date.parse(report.generated_at) && ms < Date.now()));
  // Its key was retired a second after the authority stamped these signatures: they verify today, under a retired key.
  const retiredAt = iso(Math.max(...stamped) + 1000);
  const after = verifyReport(report, marked({ stamps_from: report.generated_at, retired_at: retiredAt, signed_only: [] }));
  assert.equal(after.ok, true);
  assert.deepEqual(after.results.map((r) => [r.key_status, r.key_retired_at]), Array(2).fill(["retired", retiredAt]));
  // The same retired key with a closed list and no day from which it stamped everything. The authority's stamp is real
  // and came before the key retired, and the report is still refused: it is not on the list. On the list, it verifies.
  // (This needs no openssl, so the rule is held wherever the tests run.)
  const closed = verifyReport(report, marked({ retired_at: retiredAt, signed_only: [] }));
  assert.deepEqual([closed.ok, closed.results.map((r) => r.reason)], [false, Array(2).fill("this report is not among the 0 that this key signed")]);
  assert.equal(verifyReport(report, marked({ retired_at: retiredAt, signed_only: [after.digest] })).ok, true);
  // Retired a minute before the stamp: nothing the authority saw only afterwards verifies.
  const before = verifyReport(report, marked({ retired_at: iso(Math.min(...stamped) - 60_000) }));
  assert.equal(before.ok, false);
  for (const r of before.results) assert.match(r.reason, /^this report was stamped \S+, after EpochCore retired this key \(\S+\)$/);
  // The same signatures with their tokens cut off: under a key that stamps they fail; under one that needn't, they are what they always were.
  const bare = { ...report, signatures: report.signatures.map(({ timestamp: _t, ...s }) => s) };
  assert.equal(verifyReport(bare, marked({ stamps_from: report.generated_at })).ok, false);
  assert.equal(verifyReport(bare, keys).ok, true);
  // The files for OpenSSL: a token and a command for each signature, and the two roots the list names.
  const bundle = opensslBundle(report, keys);
  assert.deepEqual(Object.keys(bundle.stamp_files), ["ed25519.tsr", "ml-dsa-87.tsr", "tsa-roots.pem"]);
  assert.equal(Buffer.from(bundle.stamp_files["tsa-roots.pem"]).toString("latin1").match(/-----BEGIN CERTIFICATE-----/g).length, 2);
});

test("a request is SHA-256 of the bytes, a fresh nonce and 'send your certificates', as OpenSSL reads it", { skip: noOpenssl }, async () => {
  const { spawnSync } = await import("node:child_process");
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { query, nonce } = timestampQuery(data);
  const dir = mkdtempSync(join(tmpdir(), "qs-tsq-"));
  writeFileSync(join(dir, "q.tsq"), query);
  const out = spawnSync("openssl", ["ts", "-query", "-in", "q.tsq", "-text"], { cwd: dir, encoding: "utf8" }).stdout;
  assert.match(out, /Version: 1/);
  assert.match(out, /Hash Algorithm: sha256/);
  assert.equal(out.match(/Message data:\s*([\s\S]*?)Policy OID/)[1].replace(/^\s*[0-9a-f]{4} - /gm, "").replace(/\s{2,}.*$/gm, "").replace(/[\s-]/g, "").slice(0, 64),
    createHash("sha256").update(data).digest("hex"));
  assert.match(out, /Certificate required: yes/);
  assert.equal(BigInt(`0x${out.match(/Nonce: 0x([0-9A-F]+)/)[1]}`), BigInt(`0x${Buffer.from(nonce).toString("hex")}`));
  assert.notDeepEqual(timestampQuery(data).nonce, nonce);                              // a new nonce every time
});

test("asking an authority: the token it returns verifies under its root; a reply for other bytes or another request is refused", { skip: noOpenssl }, async (t) => {
  const tsa = testAuthority();
  t.after(tsa.close);
  const stamped = await requestStamp("https://tsa.example/stamp", data, { fetcher: tsa.fetcher });
  const v = verifyToken(stamped, data, [tsa.root]);
  assert.deepEqual([v.ok, v.authority, v.problems], [true, "Test Timestamp Authority", []]);
  assert.ok(Math.abs(Date.parse(v.time) - Date.now()) < 120_000);
  assert.deepEqual(tsa.asked, ["https://tsa.example/stamp"]);
  assert.equal(verifyToken(stamped, data, [tsa.otherRoot()]).ok, false);                // a root that didn't issue it

  // an authority (or someone in the way) that answers with a token for other bytes, or replays an older answer
  const forOther = async (url, init) => tsa.fetcher(url, { ...init, body: timestampQuery(new TextEncoder().encode("other bytes")).query });
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: forOther }), /stamped other bytes than the ones sent/);
  const old = tsa.reply(timestampQuery(data).query);
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: async () => new Response(old) }), /doesn't carry this request's nonce/);
  // an authority that is down, or says no
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: async () => new Response("busy", { status: 503 }) }), /answered 503/);
  const refusal = new Uint8Array([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02]);          // status 2: rejection, no token
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: async () => new Response(refusal) }), /refused the request \(status 2\)/);
  assert.throws(() => tokenFromReply(new Uint8Array([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00])), /sent no token/);
  await assert.rejects(requestStamp("ftp://tsa.example/stamp", data, { fetcher: tsa.fetcher }), /must be http or https/);
});

test("a token's time is kept to the millisecond and never rounded down, so a cutoff inside the same second still cuts", { skip: noOpenssl }, (t) => {
  const tsa = testAuthority({ key: "ec" });
  t.after(tsa.close);
  const at = new Date(Math.floor(Date.now() / 1000) * 1000);                           // this second, on the dot
  const whole = at.toISOString().slice(0, 19);
  const nextSecond = new Date(at.getTime() + 1000).toISOString().replace(".000Z", "Z");
  for (const [fraction, time] of [["", `${whole}Z`], ["5", `${whole}.500Z`], ["25", `${whole}.250Z`], ["123", `${whole}.123Z`],
    ["1234", `${whole}.124Z`], ["000001", `${whole}.001Z`], ["9996", nextSecond]]) {    // finer than a millisecond goes up, never down
    const v = verifyToken(tsa.token(data, { at, fraction }), data, [tsa.root]);
    assert.deepEqual([v.ok, v.time, v.problems], [true, time, []], `.${fraction}`);
    assert.ok(Date.parse(v.time) >= at.getTime() + Number(`0.${fraction || 0}`) * 1000, `.${fraction}`);
  }
});

test("a token's signer must be a timestamping certificate and nothing else", { skip: noOpenssl }, (t) => {
  const made = [];
  t.after(() => made.forEach((a) => a.close()));
  const authority = (options) => { const a = testAuthority({ key: "ec", ...options }); made.push(a); return a; };
  const proper = authority({});
  assert.deepEqual(verifyToken(proper.token(data), data, [proper.root]).problems, []);          // the same kind of token, from a proper certificate
  for (const eku of ["timeStamping", "critical,timeStamping,codeSigning", "critical,codeSigning"]) {   // not critical; also for something else; not for timestamping
    const a = authority({ eku });
    const v = verifyToken(a.token(data), data, [a.root]);
    assert.deepEqual([v.ok, v.problems], [false, ["the timestamp is signed by a certificate that isn't for timestamping alone"]], eku);
  }
  const noSign = authority({ leafUsage: "critical,keyEncipherment" });
  assert.deepEqual(verifyToken(noSign.token(data), data, [noSign.root]).problems, ["the timestamp is signed by a certificate that may not sign"]);
});

test("a token's chain must hold all the way up: each certificate must be allowed to sign the one below it", { skip: noOpenssl }, (t) => {
  const made = [];
  t.after(() => made.forEach((a) => a.close()));
  const authority = (chain) => { const a = testAuthority({ key: "ec", chain }); made.push(a); return a; };
  const good = authority("intermediate");                                               // root, a CA, the timestamping certificate
  assert.equal(good.chainHolds(), true);
  assert.deepEqual(verifyToken(good.token(data), data, [good.root]).problems, []);
  // A CA under one that allows none. Each signature in this chain is good; only the first CA's own limit says no.
  const tooLong = authority("too-long");
  assert.equal(tooLong.chainHolds(), false);                                            // OpenSSL refuses this chain too
  const long = verifyToken(tooLong.token(data), data, [tooLong.root]);
  assert.deepEqual([long.ok, long.authority, long.problems], [false, "Test Timestamp Authority", ["the timestamp's chain doesn't hold: its chain is longer than a certificate in it allows"]]);
  // A "CA" whose key usage doesn't let it sign certificates. The platform's own issuer check already turns it away
  // (so it reads as "no issuer found"); this code's check stands behind it where a platform's doesn't.
  const noSign = authority("no-cert-sign");
  assert.equal(noSign.chainHolds(), false);
  const unsigned = verifyToken(noSign.token(data), data, [noSign.root]);
  assert.equal(unsigned.ok, false);
  assert.match(unsigned.problems[0], /^the timestamp (isn't from an authority the key list trusts|'s chain doesn't hold: a certificate in its chain may not sign certificates)$/);
});

test("an authority's reply is read only as far as a token can be long", async () => {
  // A reply that never ends: 16 KB at a time, for as long as anyone reads.
  let sent = 0;
  const endless = () => new ReadableStream({ pull(c) { sent += 1; c.enqueue(new Uint8Array(16 * 1024)); } });
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: async () => new Response(endless()) }), /the timestamp authority's reply is too large/);
  assert.ok(sent <= 8, `read ${sent} pieces of an endless reply`);                       // 64 KB and no further
  sent = 0;
  await assert.rejects(requestStamp("https://tsa.example/stamp", data, { fetcher: async () => new Response(endless(), { headers: { "content-length": "5000000" } }) }),
    /the timestamp authority's reply is too large/);
  assert.ok(sent <= 2, `read ${sent} pieces of a reply that said it was 5 MB`);           // turned away by its stated size
});
