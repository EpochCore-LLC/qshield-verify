// A timestamp authority for the tests, made when they run: a root certificate, a timestamping certificate under it, and
// replies signed by the openssl command line (`openssl ts -reply`). So every token here is one OpenSSL made, checked by
// src/timestamp.mjs, and no key is ever committed. `available` is false where the openssl command isn't there; the
// tests that need it skip, as the OpenSSL checks in report.test.mjs do.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const run = (dir, args) => spawnSync("openssl", args, { cwd: dir, encoding: "buffer" });
export const available = (() => { const r = spawnSync("openssl", ["version"], { encoding: "utf8" }); return r.status === 0 && /OpenSSL [3-9]\./.test(r.stdout); })();

const lenOf = (n) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
const der = (tag, ...parts) => { const body = Buffer.concat(parts.map((p) => Buffer.from(p))); return Buffer.concat([Buffer.from([tag, ...lenOf(body.length)]), body]); };

/**
 * A test authority. `reply(query)` answers one TimeStampReq (DER) with a TimeStampResp (DER), as a real one would;
 * `fetcher` is a fetch that sends every POST to it; `root` is its root certificate (DER), which the key list would pin;
 * `otherRoot()` makes an unrelated root, for "this token isn't from an authority we trust". `listen()` puts it on
 * http://127.0.0.1 for a command run as its own process, and gives `{ url, asked(), close() }`. `close()` removes its
 * folder. Its time is this machine's clock: `openssl ts` offers no way to stamp another time.
 *
 * `token(data, { at, fraction })` is for what `openssl ts` won't do: a token with a time the test chooses (to the
 * fraction of a second), or signed by a certificate OpenSSL's own timestamp code refuses to sign with. It is the same
 * structure (CMS signed data over a TSTInfo, naming its signer's certificate), signed by `openssl cms -sign -cades`.
 *
 * What the authority is made of:
 *   chain       "direct": the root signs the timestamping certificate. "intermediate": root, then a CA that allows no
 *               CA under it, then the certificate. "too-long": one CA more under that one than it allows.
 *               "no-cert-sign": the CA in between is not allowed to sign certificates (its key usage says so).
 *   eku         the timestamping certificate's extended key usage, as OpenSSL writes it (a real one: critical,timeStamping)
 *   leafUsage   its key usage
 *   key         "rsa" or "ec" (P-256): every key of the authority
 */
export function testAuthority({ name = "Test Timestamp Authority", chain = "direct", eku = "critical,timeStamping", leafUsage = "critical,digitalSignature", key = "rsa" } = {}) {
  if (!available) throw new Error("the openssl command is needed for a test timestamp authority");
  const dir = mkdtempSync(join(tmpdir(), "qs-tsa-"));
  const ok = (r, what) => { if (r.status !== 0) throw new Error(`${what}: ${r.stderr?.toString().trim().split("\n").pop()}`); return r; };
  const newKey = key === "ec" ? ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"] : ["-newkey", "rsa:2048"];
  const makeRoot = (prefix, cn) => ok(run(dir, ["req", "-x509", ...newKey, "-nodes", "-keyout", `${prefix}.key`, "-out", `${prefix}.pem`, "-subj", `/CN=${cn}`,
    "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]), "the test root");
  /** A certificate named `cn`, signed by `issuer`'s key, with these extensions. */
  const issue = (prefix, cn, issuer, extensions) => {
    ok(run(dir, ["req", ...newKey, "-nodes", "-keyout", `${prefix}.key`, "-out", `${prefix}.csr`, "-subj", `/CN=${cn}`]), `the request for ${cn}`);
    writeFileSync(join(dir, `${prefix}.cnf`), extensions.join("\n") + "\n");
    ok(run(dir, ["x509", "-req", "-in", `${prefix}.csr`, "-CA", `${issuer}.pem`, "-CAkey", `${issuer}.key`, "-CAcreateserial", "-out", `${prefix}.pem`, "-days", "2", "-extfile", `${prefix}.cnf`]), `the certificate for ${cn}`);
  };
  const CA = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"];
  makeRoot("root", `${name} Root`);
  const between = [];                                            // the CA certificates between the root and the signer, top first
  if (chain !== "direct") {
    issue("inter", `${name} Issuing CA`, "root", chain === "no-cert-sign" ? ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,digitalSignature"] : ["basicConstraints=critical,CA:TRUE,pathlen:0", CA[1]]);
    between.push("inter");
    if (chain === "too-long") { issue("sub", `${name} Second CA`, "inter", CA); between.push("sub"); }
  }
  issue("tsa", name, between.at(-1) ?? "root", ["basicConstraints=critical,CA:FALSE", `keyUsage=${leafUsage}`, `extendedKeyUsage=${eku}`]);
  // The certificates a token carries beside its signer's: what stands between it and the root, and the root.
  writeFileSync(join(dir, "chain.pem"), [...between, "root"].map((p) => readFileSync(join(dir, `${p}.pem`), "utf8")).join(""));
  writeFileSync(join(dir, "tsaserial"), "01\n");
  writeFileSync(join(dir, "tsa.cnf"), ["[ tsa ]", "default_tsa = tsa_config", "[ tsa_config ]", "dir = .", "serial = ./tsaserial", "crypto_device = builtin",
    "signer_cert = ./tsa.pem", "certs = ./chain.pem", "signer_key = ./tsa.key", "signer_digest = sha256", "default_policy = 1.2.3.4.1", "digests = sha256, sha384, sha512",
    "accuracy = secs:1", "ordering = no", "tsa_name = yes", "ess_cert_id_chain = no", "ess_cert_id_alg = sha256", ""].join("\n"));
  const derOf = (pem) => ok(run(dir, ["x509", "-in", pem, "-outform", "DER"]), "the certificate").stdout;
  let n = 0;
  const reply = (query) => {
    const q = `q${++n}.tsq`, r = `r${n}.tsr`;
    writeFileSync(join(dir, q), query);
    ok(run(dir, ["ts", "-reply", "-config", "tsa.cnf", "-queryfile", q, "-out", r]), "the test authority's reply");
    return new Uint8Array(readFileSync(join(dir, r)));
  };
  const token = (data, { at = new Date(), fraction = "" } = {}) => {
    const time = `${at.toISOString().slice(0, 19).replace(/[-:T]/g, "")}${fraction ? `.${fraction}` : ""}Z`;
    const sha256 = der(0x30, der(0x06, Buffer.from("608648016503040201", "hex")), der(0x05));
    // TSTInfo: version 1, a policy, what was stamped (SHA-256), a serial number, the time.
    const info = der(0x30, der(0x02, [1]), der(0x06, [0x2a, 0x03, 0x04, 0x01]), der(0x30, sha256, der(0x04, createHash("sha256").update(data).digest())),
      der(0x02, [1 + (++n % 120)]), der(0x18, Buffer.from(time, "latin1")));
    writeFileSync(join(dir, `i${n}.der`), info);
    ok(run(dir, ["cms", "-sign", "-in", `i${n}.der`, "-binary", "-nodetach", "-outform", "DER", "-out", `t${n}.der`, "-signer", "tsa.pem", "-inkey", "tsa.key", "-certfile", "chain.pem",
      "-econtent_type", "1.2.840.113549.1.9.16.1.4", "-cades", "-md", "sha256"]), "the test authority's own token");
    return new Uint8Array(readFileSync(join(dir, `t${n}.der`)));
  };
  const asked = [];
  const fetcher = async (url, init = {}) => {
    asked.push(String(url));
    if (init.method !== "POST" || init.headers?.["content-type"] !== "application/timestamp-query") return new Response("bad request", { status: 400 });
    return new Response(reply(new Uint8Array(init.body)), { status: 200, headers: { "content-type": "application/timestamp-reply" } });
  };
  const listen = async () => {
    const { createServer } = await import("node:http");
    let hits = 0;
    const server = createServer((req, res) => {
      const parts = [];
      req.on("data", (d) => parts.push(d)).on("end", () => {
        hits += 1;
        if (req.method !== "POST" || req.headers["content-type"] !== "application/timestamp-query") { res.writeHead(400).end("bad request"); return; }
        try {
          res.writeHead(200, { "content-type": "application/timestamp-reply" }).end(Buffer.from(reply(new Uint8Array(Buffer.concat(parts)))));
        } catch (e) { res.writeHead(500).end(String(e.message)); }
      });
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    return { url: `http://127.0.0.1:${server.address().port}/`, asked: () => hits, close: () => new Promise((r) => server.close(r)) };
  };
  return {
    name, dir, reply, token, fetcher, asked, listen,
    root: new Uint8Array(derOf("root.pem")),
    root_b64: Buffer.from(derOf("root.pem")).toString("base64"),
    otherRoot: () => { makeRoot("other", "Some Other Root"); return new Uint8Array(derOf("other.pem")); },
    /** Whether OpenSSL itself takes this authority's chain, from the root down to the timestamping certificate. */
    chainHolds: () => { const between = join(dir, "chain.pem"); return run(dir, ["verify", "-CAfile", "root.pem", "-untrusted", between, "-purpose", "any", "tsa.pem"]).status === 0; },
    close: () => rmSync(dir, { recursive: true, force: true }),
  };
}
