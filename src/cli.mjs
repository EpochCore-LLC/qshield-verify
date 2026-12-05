#!/usr/bin/env node
// qshield-verify: check a Q-Shield proof report or a signed collector release against EpochCore's published keys.
// It only checks. It has no signing command and no keys that could sign: those stay with EpochCore.
//
//   node src/cli.mjs verify REPORT.json [--keys KEYS.json] [--qrng-fetch | --qrng-job JOB.json]
//       exit 0 only if both signatures on the report check out against the published keys. With --qrng-fetch, also
//       only if the bytes the report says it drew are one of the takes of the IBM job it names, by the record
//       EpochCore's storage service publishes for that job, which this then fetches itself
//       (https://pqc.epochcoreqcs.com/pqc/qrng/jobs/<job id>.json), deposited before the report existed.
//       --qrng-job JOB.json holds the report to a record saved earlier instead: that answer is only as good as where
//       the file came from, and the result says it was a file
//   node src/cli.mjs verify-release RELEASE.json [--file qshield.tar] [--keys KEYS.json]
//       exit 0 only if both signatures on the release check out, and (with --file) the file's SHA-256 is the one signed
//   node src/cli.mjs export-openssl REPORT.json --dir DIR [--keys KEYS.json]
//       the files and commands to check the report with OpenSSL 3.5+ alone, without this code
//
// A signature may carry a timestamp from an outside authority (RFC 3161, src/timestamp.mjs). `verify` checks it against
// the authorities the key list names and prints its time (stamped_at) and signer (stamped_by); `export-openssl` writes
// each token with the OpenSSL command that checks it.
//
// --keys defaults to the KEYS.json beside this package. Check that file against https://epochcoreqcs.com/qshield-keys
// (the page prints its SHA-256) before you rely on it: the signatures only show that these keys signed; the published
// key ids show the keys are EpochCore's.
//
// In the EpochCore-LLC/q-shield repository this file is prove/src/verify-cli.mjs; the public qshield-verify repository
// carries it as src/cli.mjs, next to unchanged copies of the modules that sign and check reports there.
import { createHash } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { opensslBundle, qrngCheck, verifyInstructions, verifyReport } from "./report.mjs";
import { verifyRelease } from "./release.mjs";

export const DEFAULT_KEYS = join(dirname(fileURLToPath(import.meta.url)), "..", "KEYS.json");
/** Where EpochCore's storage service publishes the record of each IBM job in its random-byte pool. */
export const QRNG_RECORDS = "https://pqc.epochcoreqcs.com/pqc/qrng/jobs/";
const RECORD_MAX_BYTES = 1_000_000;

/**
 * The published record of the IBM job a report names, fetched from EpochCore's storage service itself: the record a
 * check should rest on, where a file someone handed over could say anything. The job's id goes into the address only
 * in the form the service takes, the answer is read up to a size no record reaches, and a redirect is not followed.
 * Returns { url, record }; throws with the reason when there is no such record to be had.
 */
export async function fetchQrngRecord(report, { fetcher = fetch, timeoutMs = 15_000 } = {}) {
  const id = report?.signing_entropy?.qrng_job_id;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{8,64}$/.test(id)) throw new Error("this report names no IBM job whose record could be fetched");
  const url = `${QRNG_RECORDS}${id}.json`;
  let text;
  try {
    const r = await fetcher(url, { redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
    const parts = [];
    let size = 0;
    for (const reader = r.body.getReader(); ;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > RECORD_MAX_BYTES) { await reader.cancel(); throw new Error("the answer is longer than any job's record"); }
      parts.push(value);
    }
    text = Buffer.concat(parts).toString("utf8");
  } catch (e) {
    throw new Error(`the job's record couldn't be fetched from ${url} (${String(e?.message ?? e).slice(0, 160)})`);
  }
  try { return { url, record: JSON.parse(text) }; } catch { throw new Error(`what ${url} answered isn't a job's record`); }
}
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const print = (value) => process.stdout.write(JSON.stringify(value, null, 2) + "\n");

/** SHA-256 of a file, read as a stream (a collector archive is about 150 MB). */
export function fileSha256(path) {
  return new Promise((resolve, reject) => {
    const h = createHash("sha256");
    createReadStream(path).on("error", reject).on("data", (b) => h.update(b)).on("end", () => resolve(h.digest("hex")));
  });
}

/** Runs one command; returns the exit code. */
export async function main(argv) {
  const [command, ...rest] = argv;
  const { values: opt, positionals } = parseArgs({
    args: rest, allowPositionals: true,
    options: { keys: { type: "string" }, dir: { type: "string" }, file: { type: "string" }, "qrng-job": { type: "string" }, "qrng-fetch": { type: "boolean" } },
  });
  const keys = () => readJson(opt.keys ?? DEFAULT_KEYS);
  switch (command) {
    case "verify": {
      if (!positionals[0]) throw new Error("verify needs REPORT.json");
      // The Heron check is run when it is asked for, never passed over quietly: an empty path (a shell variable that
      // wasn't set) is refused, not read as "no check".
      const saved = opt["qrng-job"];
      if (saved !== undefined && saved.trim() === "") throw new Error("--qrng-job was given no file, so the check it asks for could not run");
      if (saved !== undefined && opt["qrng-fetch"]) throw new Error("--qrng-fetch and --qrng-job are two ways to do one check: give one");
      const report = readJson(positionals[0]);
      const result = verifyReport(report, keys());
      if (saved !== undefined || opt["qrng-fetch"]) {
        // The report's IBM Heron bytes against the job's record (report.mjs qrngCheck). When the report existed is a
        // timestamp's time where one of its signatures carries one that checked out: the earlier of them.
        const stamps = result.results.filter((r) => r.ok && r.stamped_at).map((r) => r.stamped_at).sort((a, b) => Date.parse(a) - Date.parse(b));
        const held = { stampedAt: stamps[0] ?? null };
        if (saved !== undefined) result.qrng = { ...qrngCheck(report, readJson(saved), held), record_from: "a file" };
        else {
          try {
            const got = await fetchQrngRecord(report);
            result.qrng = { ...qrngCheck(report, got.record, held), record_from: got.url };
          } catch (e) {
            result.qrng = { ...qrngCheck(report, null, held), ok: false, problems: [e.message], record_from: null };
          }
        }
      }
      print(result);
      return result.ok && (result.qrng?.ok ?? true) ? 0 : 1;
    }
    case "verify-release": {
      if (!positionals[0]) throw new Error("verify-release needs RELEASE.json");
      const statement = readJson(positionals[0]);
      const result = verifyRelease(statement, keys());
      if (opt.file) {
        if (!existsSync(opt.file)) throw new Error(`${opt.file} not found`);
        const sha256 = await fileSha256(opt.file);
        result.file = { path: opt.file, sha256, matches: sha256 === statement.sha256 };
        if (!result.file.matches) { result.ok = false; result.problems.push("the file's SHA-256 is not the one signed"); }
      }
      print(result);
      return result.ok ? 0 : 1;
    }
    case "export-openssl": {
      if (!positionals[0] || !opt.dir) throw new Error("export-openssl needs REPORT.json and --dir DIR");
      const bundle = opensslBundle(readJson(positionals[0]), keys());
      mkdirSync(opt.dir, { recursive: true });
      // stamp_files: each signature's timestamp token and the authorities' roots, when the report carries timestamps
      for (const [name, bytes] of Object.entries({ ...bundle.files, ...bundle.stamp_files })) writeFileSync(join(opt.dir, name), bytes);
      writeFileSync(join(opt.dir, "VERIFY.txt"), verifyInstructions(bundle).join("\n"));
      print({ dir: opt.dir, digest: bundle.digest, commands: [...bundle.commands, ...bundle.stamp_commands] });
      return 0;
    }
    default:
      throw new Error("usage: verify REPORT.json [--qrng-fetch | --qrng-job JOB.json] | verify-release RELEASE.json [--file qshield.tar] | export-openssl REPORT.json --dir DIR  (each takes --keys KEYS.json)");
  }
}

const realOr = (p) => { try { return realpathSync(p); } catch { return p; } };
// run as a command, not when imported by the tests
if (process.argv[1] && realOr(fileURLToPath(import.meta.url)) === realOr(process.argv[1])) main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
  process.stderr.write(`qshield-verify: ${e.message}\n`);
  process.exitCode = 2;
});
