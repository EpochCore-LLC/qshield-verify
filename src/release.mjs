// A signed collector release: EpochCore's statement that one qshield.tar (the self-run collector, deploy/COLLECTOR.md)
// is the file it built and published, signed with the same published keys as a proof report (KEYS.json).
//
// What is signed, exactly, so anyone can check it with OpenSSL alone:
//   statement = { schema, artifact, version, sha256, source_commit, image_id, signed_at }   (no "signatures")
//   release.json = the RFC 8785 canonical JSON of statement (UTF-8): the exact bytes a partner downloads
//   digest  = lowercase hex SHA-256 of release.json
//   message = the ASCII bytes "qshield-collector-release-v1:" + digest
// Ed25519 and one ML-DSA key each sign `message`, as for a report, but under this statement's own prefix: a report
// signature can never be passed off as a release signature, or the other way round.
// `sha256` is the SHA-256 of qshield.tar itself, so the chain a partner checks is: their file's hash equals `sha256`
// in release.json, release.json hashes to `digest`, and both signatures over prefix + digest verify with the
// published keys.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

import { canonicalize } from "./jcs.mjs";
import { KEYS_SCHEMA, checkSignatures, notOkReasons, opensslKeyFiles, publishedKey, signMessage } from "./report.mjs";

export const RELEASE_SCHEMA = "qshield/collector-release/v1";
export const RELEASE_PREFIX = "qshield-collector-release-v1:";
export const RELEASE_ARTIFACT = "qshield.tar";
export const RELEASE_FILE = "release.json";

/** The products a release statement can name. Each has its own schema and its own signing prefix, so a signature
 *  made for one product's file can never be passed off as the other's. The front door (frontdoor/, deploy/FRONTDOOR.md)
 *  is signed exactly as the collector is; only these three strings differ. */
export const PRODUCTS = {
  collector: { schema: RELEASE_SCHEMA, prefix: RELEASE_PREFIX, artifact: RELEASE_ARTIFACT },
  frontdoor: { schema: "qshield/frontdoor-release/v1", prefix: "qshield-frontdoor-release-v1:", artifact: "qshield-frontdoor.tar" },
  // The migration agent (agent/, deploy/AGENT.md). Its key here is "migrator": the web app's /api/agent/... paths belong
  // to the running agents themselves, so the download lives under /api/migrator.
  migrator: { schema: "qshield/agent-release/v1", prefix: "qshield-agent-release-v1:", artifact: "qshield-agent.tar" },
};

/** The product a statement is for, by its schema and file name together; null when they don't name one. */
export function productOf(statement) {
  return Object.values(PRODUCTS).find((p) => p.schema === statement?.schema && p.artifact === statement?.artifact) ?? null;
}

/** What each field must look like: the publish run's own values (collector.yml outputs). */
const FIELDS = {
  version: [/^\d{1,4}\.\d{1,4}\.\d{1,4}$/, "The version must look like 0.2.0"],
  sha256: [/^[0-9a-f]{64}$/, "The SHA-256 must be 64 lower-case hex characters"],
  source_commit: [/^[0-9a-f]{40}$/, "The source commit must be the full 40-character commit hash"],
  image_id: [/^sha256:[0-9a-f]{64}$/, "The image ID must be sha256: followed by 64 lower-case hex characters"],
};

/** Why these fields can't be signed (a sentence without its full stop), or null. */
export function releaseProblem(fields) {
  for (const [name, [re, want]] of Object.entries(FIELDS)) {
    if (typeof fields?.[name] !== "string" || !re.test(fields[name])) return want;
  }
  return null;
}

/** The statement, unsigned. Throws on a field the publish run could not have produced. */
export function buildRelease({ version, sha256: hash, sourceCommit, imageId, signedAt, product = "collector" }) {
  const fields = { version, sha256: hash, source_commit: sourceCommit, image_id: imageId };
  const problem = releaseProblem(fields);
  if (problem) throw new Error(problem);
  if (!Object.hasOwn(PRODUCTS, product)) throw new Error(`No such product: ${product}`);
  return {
    schema: PRODUCTS[product].schema, artifact: PRODUCTS[product].artifact, ...fields,
    signed_at: signedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
}

/** release.json: the canonical statement without its signatures, byte for byte what is hashed. */
export function releaseText(statement) {
  const { signatures: _ignored, ...body } = statement;
  return canonicalize(body);
}

/** The digest and the exact bytes both keys sign: the statement's own product prefix + digest. A statement that
 *  names no known product gets the collector's prefix, and verifyRelease then refuses it by its schema. */
export function releaseMessage(statement) {
  const digest = bytesToHex(sha256(new TextEncoder().encode(releaseText(statement))));
  const prefix = (productOf(statement) ?? PRODUCTS.collector).prefix;
  return { digest, message: new TextEncoder().encode(prefix + digest) };
}

/** Sign a statement with both keys of a key file (CSPRNG randomness for ML-DSA; nothing else is recorded). */
export function signRelease(statement, keyFile) {
  const { signatures: _old, ...body } = statement;
  return { ...body, signatures: signMessage(releaseMessage(body).message, keyFile) };
}

/** Every required signature checked against the published keys, never keys carried in the statement. */
export function verifyRelease(signed, published) {
  const { digest, message } = releaseMessage(signed);
  const { problems, results } = checkSignatures(signed?.signatures, message, published, "this release", { signedAt: signed?.signed_at, digest, kind: "release" });
  const fieldProblem = releaseProblem(signed);
  if (fieldProblem) problems.push(fieldProblem);
  const schemaOk = productOf(signed) !== null && published.schema === KEYS_SCHEMA;
  return { ok: schemaOk && problems.length === 0 && results.every((r) => r.ok), schema_ok: schemaOk, problems, digest, results };
}

/** The files and OpenSSL commands a partner uses to check qshield.tar without Q-Shield. message.bin is not handed
 *  over: the partner makes it from release.json, so the digest they check is one they computed. `key_ids` ties each
 *  .pub.der the partner used to EpochCore: a key id is the first 16 hex characters (upper case) of the SHA-256 of the
 *  raw public key (report.mjs keyId), which is the last bytes of the DER file. The partner compares what it prints with
 *  the ids published at epochcoreqcs.com/qshield-keys, not with any id this app shows. */
export function releaseBundle(signed, published) {
  const { digest } = releaseMessage(signed);
  const { prefix, artifact } = productOf(signed) ?? PRODUCTS.collector;
  const { files, commands } = opensslKeyFiles(signed.signatures, published);
  // OpenSSL checks the signatures and nothing else, so the files are made only for a statement that also passes what
  // the key list says about its keys (report.mjs opensslBundle does the same for a report).
  const v = verifyRelease(signed, published);
  if (!v.ok) throw new Error(`cannot export: this release does not verify against the key list (${notOkReasons(v)})`);
  const keyIds = signed.signatures.map((s) => {
    const raw = publishedKey(published, s.alg, s.key_id).key.public_b64;
    const n = Buffer.from(raw, "base64").length;
    return { alg: s.alg, key_id: s.key_id, command: `tail -c ${n} ${s.alg.toLowerCase()}.pub.der | openssl dgst -sha256 -r | cut -c 1-16 | tr a-f A-F` };
  });
  return {
    key_ids: keyIds,
    digest,
    files: { [RELEASE_FILE]: new TextEncoder().encode(releaseText(signed)), ...files },
    hash_file: `openssl dgst -sha256 ${artifact}`,
    hash_statement: `openssl dgst -sha256 ${RELEASE_FILE}`,
    make_message: `printf '${prefix}%s' "$(openssl dgst -sha256 -r ${RELEASE_FILE} | cut -d ' ' -f 1)" > message.bin`,
    verify: commands,
  };
}
