// The verify-only command-line tool (src/verify-cli.mjs; src/cli.mjs in the public qshield-verify repository), run as a
// command, the way an auditor runs it. Reports are signed here with throwaway keys made for the test; the one real
// signature is EpochCore's signed collector release v0.2.0, checked against the published KEYS.json.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { buildReport, generateKeyFile, publicKeys, signReport, stampSignatures } from "../src/report.mjs";
import { available, testAuthority } from "./tsa.mjs";

const CLI = fileURLToPath(new URL("../src/cli.mjs", import.meta.url));
const RELEASE = fileURLToPath(new URL("./fixtures/release-v0.2.0.json", import.meta.url));
const run = (...args) => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  return { code: r.status, out: r.stdout ? JSON.parse(r.stdout) : null, err: r.stderr };
};

function signedReport() {
  const dir = mkdtempSync(join(tmpdir(), "qshield-verify-"));
  const keyFile = generateKeyFile();
  const report = signReport(buildReport({
    engagementId: "example-2026-11-04-0001", profile: "mid_market", findings: [], audit: { verdict: "pass" },
    generatedAt: "2026-11-04T12:00:00Z",
  }), keyFile);
  const files = { dir, report: join(dir, "report.json"), keys: join(dir, "keys.json") };
  writeFileSync(files.report, JSON.stringify(report));
  writeFileSync(files.keys, JSON.stringify(publicKeys(keyFile)));
  return { ...files, data: report, published: publicKeys(keyFile) };
}
const publicKeysOf = (r) => structuredClone(r.published);

test("verify: a signed report checks out against its published keys (exit 0); a changed one doesn't (exit 1)", () => {
  const r = signedReport();
  const ok = run("verify", r.report, "--keys", r.keys);
  assert.equal(ok.code, 0);
  assert.equal(ok.out.ok, true);
  assert.deepEqual(ok.out.results.map((x) => [x.alg, x.ok]), [["Ed25519", true], ["ML-DSA-87", true]]);

  writeFileSync(r.report, JSON.stringify({ ...r.data, audit: { verdict: "fail" } }));
  const bad = run("verify", r.report, "--keys", r.keys);
  assert.equal(bad.code, 1);
  assert.deepEqual(bad.out.results.map((x) => x.reason), ["signature does not match this report", "signature does not match this report"]);
});

test("verify: the default keys are the published KEYS.json, and a report signed with other keys fails against them", () => {
  const r = signedReport();
  const res = run("verify", r.report);
  assert.equal(res.code, 1);
  assert.ok(res.out.results.every((x) => x.reason === "signed by a key that is not published"));
});

test("verify-release: EpochCore's signed v0.2.0 release checks out against the published keys", () => {
  const res = run("verify-release", RELEASE);
  assert.equal(res.code, 0);
  assert.equal(res.out.digest, "d72e2a3f18a25ad219e41dcc7fa661ecc3a485373fa90c172d21570b0e52cec6");
  assert.deepEqual(res.out.results.map((x) => [x.alg, x.key_id, x.ok]), [["Ed25519", "D72A8F9C5DE25146", true], ["ML-DSA-87", "11055C6262215FAB", true]]);
  // A changed field breaks both signatures.
  const dir = mkdtempSync(join(tmpdir(), "qshield-verify-"));
  const changed = join(dir, "release.json");
  writeFileSync(changed, JSON.stringify({ ...JSON.parse(readFileSync(RELEASE, "utf8")), version: "0.2.1" }));
  const bad = run("verify-release", changed);
  assert.equal(bad.code, 1);
  assert.ok(bad.out.results.every((x) => !x.ok));
});

test("verify-release --file: a file whose SHA-256 isn't the signed one fails, with the hash it computed", () => {
  const dir = mkdtempSync(join(tmpdir(), "qshield-verify-"));
  const tar = join(dir, "qshield.tar");
  writeFileSync(tar, "not the released archive");
  const res = run("verify-release", RELEASE, "--file", tar);
  assert.equal(res.code, 1);
  assert.deepEqual(res.out.file, { path: tar, sha256: createHash("sha256").update("not the released archive").digest("hex"), matches: false });
  assert.ok(res.out.problems.includes("the file's SHA-256 is not the one signed"));
  assert.ok(res.out.results.every((x) => x.ok));          // the signatures themselves are still EpochCore's
});

test("export-openssl writes message.bin, the keys, the signatures and VERIFY.txt", () => {
  const r = signedReport();
  const out = join(r.dir, "openssl");
  const res = run("export-openssl", r.report, "--dir", out, "--keys", r.keys);
  assert.equal(res.code, 0);
  for (const f of ["message.bin", "ed25519.pub.der", "ed25519.sig", "ml-dsa-87.pub.der", "ml-dsa-87.sig", "VERIFY.txt"]) {
    assert.ok(existsSync(join(out, f)), f);
  }
  assert.equal(readFileSync(join(out, "message.bin"), "utf8"), `qshield-proof-report-v1:${res.out.digest}`);
});

test("a report whose signatures carry timestamps: verify gives each one's time and signer; export-openssl writes the tokens, and OpenSSL checks them",
  { skip: !available && "the openssl command isn't here" }, async (t) => {
    const tsa = testAuthority();                              // an authority made for this test; its replies are signed by `openssl ts`
    t.after(tsa.close);
    const r = signedReport();
    const published = { ...publicKeysOf(r), timestamp_authorities: [{ name: "Test TSA", url: "https://tsa.example/stamp", root_b64: tsa.root_b64 }] };
    writeFileSync(r.keys, JSON.stringify(published));
    writeFileSync(r.report, JSON.stringify(await stampSignatures(r.data, published, { fetcher: tsa.fetcher })));
    const ok = run("verify", r.report, "--keys", r.keys);
    assert.equal(ok.code, 0);
    for (const x of ok.out.results) {
      assert.equal(x.stamped_by, "Test Timestamp Authority");
      assert.match(x.stamped_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    }
    const out = join(r.dir, "openssl");
    const res = run("export-openssl", r.report, "--dir", out, "--keys", r.keys);
    assert.equal(res.code, 0);
    for (const f of ["ed25519.tsr", "ml-dsa-87.tsr", "tsa-roots.pem"]) assert.ok(existsSync(join(out, f)), f);
    const stampCommands = res.out.commands.filter((c) => c.startsWith("openssl ts "));
    assert.equal(stampCommands.length, 2);
    for (const command of stampCommands) {
      const o = spawnSync("openssl", command.split(" ").slice(1), { cwd: out, encoding: "utf8" });
      assert.match(o.stdout + o.stderr, /Verification: OK/, command);
    }
    assert.match(readFileSync(join(out, "VERIFY.txt"), "utf8"), /Each signature also carries a timestamp \(RFC 3161\)/);
    // The same report against a key list from before the authority was named: the signatures are still the keys', and
    // each result says why its timestamp counts for nothing there.
    writeFileSync(r.keys, JSON.stringify(publicKeysOf(r)));
    const plain = run("verify", r.report, "--keys", r.keys);
    assert.equal(plain.code, 0);
    assert.ok(plain.out.results.every((x) => x.stamp_problem === "no timestamp authority is trusted in the key list" && x.stamped_at === undefined));
    // A key the list says stamps everything, and a report whose tokens were cut off: it fails.
    writeFileSync(r.keys, JSON.stringify({ ...published, keys: published.keys.map((k) => ({ ...k, stamps_from: "2026-11-01T00:00:00Z" })) }));
    assert.equal(run("verify", r.report, "--keys", r.keys).code, 0);
    writeFileSync(r.report, JSON.stringify(r.data));
    const bare = run("verify", r.report, "--keys", r.keys);
    assert.equal(bare.code, 1);
    assert.ok(bare.out.results.every((x) => /carries no timestamp that checks out/.test(x.reason)));
  });

test("verify --qrng-job: the bytes a report drew, held against the job's published record", () => {
  const dir = mkdtempSync(join(tmpdir(), "qshield-verify-"));
  const keyFile = generateKeyFile();
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  const job = Buffer.alloc(128, 5).map((x, i) => (x * 31 + i * 7) % 251);                   // one job's bytes: four takes
  const report = signReport(buildReport({ engagementId: "example-2026-12-05-0002", profile: "mid_market", findings: [], audit: { verdict: "pass" }, generatedAt: "2026-12-05T12:00:00Z" }),
    keyFile, { qrng: { bytes: new Uint8Array(job.subarray(32, 64)), job_id: "d8heronjob0000000001", backend: "ibm_fez" } });
  // The job's record as EpochCore's storage service publishes it: written when the job is deposited.
  const record = { job_id: "d8heronjob0000000001", backend: "ibm_fez", deposited_at: "2026-12-01T00:00:00.000Z", bytes: 128, sha256: sha(job), takes: 4, drawn_takes: 2, in_pool: true,
    take_sha256: [0, 1, 2, 3].map((i) => sha(job.subarray(i * 32, i * 32 + 32))) };
  const files = { report: join(dir, "report.json"), keys: join(dir, "keys.json"), job: join(dir, "job.json") };
  writeFileSync(files.report, JSON.stringify(report));
  writeFileSync(files.keys, JSON.stringify(publicKeys(keyFile)));
  writeFileSync(files.job, JSON.stringify(record));
  const good = run("verify", files.report, "--keys", files.keys, "--qrng-job", files.job);
  assert.deepEqual([good.code, good.out.ok, good.out.qrng], [0, true, { ok: true, job_id: "d8heronjob0000000001", take: 1, deposited_at: "2026-12-01T00:00:00.000Z",
    report_time: "2026-12-05T12:00:00Z", report_time_from: "report", problems: [], record_from: "a file" }]);
  writeFileSync(files.job, JSON.stringify({ ...record, drawn_takes: 1 }));                    // by the record, that take is still in the pool
  const early = run("verify", files.report, "--keys", files.keys, "--qrng-job", files.job);
  assert.deepEqual([early.code, early.out.ok, early.out.qrng.problems], [1, true, ["by the record, that take has not left the pool"]]);
  assert.equal("qrng" in run("verify", files.report, "--keys", files.keys).out, false);       // not asked for: not said
  // Asked for with no file (a shell variable that wasn't set): refused, never read as "no check".
  const empty = run("verify", files.report, "--keys", files.keys, "--qrng-job", "");
  assert.deepEqual([empty.code, empty.out], [2, null]);
  assert.match(empty.err, /^qshield-verify: --qrng-job was given no file, so the check it asks for could not run/);
});

test("it has no way to sign: unknown commands (sign, keygen, build) are refused", () => {
  for (const cmd of ["sign", "keygen", "build", "render"]) {
    const res = run(cmd, "x");
    assert.equal(res.code, 2, cmd);
    assert.match(res.err, /^qshield-verify: usage: verify REPORT\.json/);
  }
});
