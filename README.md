# qshield-verify

Check a Q-Shield proof report, or a signed Q-Shield collector release, against EpochCore's published keys, without
trusting EpochCore's software.

Q-Shield, the scanner these reports come from: <https://epochcoreqcs.com/qshield/>.

The command-line tool only **checks** signatures: it has no signing command, and this repository holds no private
keys. A report or release that checks out against the published keys can only have been signed by whoever holds
EpochCore's private keys, and those never leave EpochCore.

## What a report's signatures show

Every Q-Shield proof report is signed twice: once with Ed25519 and once with ML-DSA (FIPS 204, the post-quantum
signature standard; ML-DSA-87 since 2026-11-03, ML-DSA-65 before). If both signatures check out against the published
keys, the report has not changed since EpochCore signed it. It is evidence for an auditor, not a certification, and it
covers only the hosts listed in the report.

## Check a report

You need Node 20 or newer.

```
git clone https://github.com/EpochCore-LLC/qshield-verify
cd qshield-verify
npm ci
node src/cli.mjs verify report.json
```

It prints the report's digest and, for each signature, whether it checks out. It exits with 0 only if both do. The
digest must equal the one printed on page 1 of the report's PDF.

## Check a collector release

A design partner who runs Q-Shield's collector on their own network downloads `qshield.tar` and its signed
`release.json` from the Q-Shield app.

```
node src/cli.mjs verify-release release.json --file qshield.tar
```

It exits with 0 only if both signatures check out and the file's SHA-256 is the one EpochCore signed.

## Check without this code

`node src/cli.mjs export-openssl report.json --dir check` writes the signed bytes, the public keys, the signatures and
the OpenSSL commands into `check/`. OpenSSL 3.5 or newer then checks both signatures on its own. [VERIFY.md](VERIFY.md)
walks through the whole check with OpenSSL only, from the PDF, with no Node at all.

OpenSSL checks the signatures and nothing else: it knows nothing of what `KEYS.json` says about a key (below). So
`export-openssl` refuses a report that fails those rules, and whether a key has since been retired or revoked is on
the keys page, not in anything OpenSSL prints.

## Are these EpochCore's keys?

The signatures show only that the keys in [KEYS.json](KEYS.json) signed. To know they are EpochCore's keys, compare
with the page EpochCore publishes at https://epochcoreqcs.com/qshield-keys:

- the SHA-256 of `KEYS.json` must equal the one printed there (`openssl dgst -sha256 KEYS.json`);
- each key id is the first 16 characters, in capitals, of the SHA-256 of the raw public key, and must equal an id
  printed there.

This repository is a second place the keys are published: on GitHub, not on EpochCore's own domain. Its
[KEYS.json](KEYS.json) holds the same keys as the page. Compare against the page first; this table is a second copy:

| Key id | Algorithm | Signs |
|---|---|---|
| `D72A8F9C5DE25146` | Ed25519 | reports and collector releases signed after the 2026-11-03 rotation |
| `11055C6262215FAB` | ML-DSA-87 | reports and collector releases signed after the 2026-11-03 rotation |
| `D4B93458E36D1F69` | Ed25519 | the two reports `KEYS.json` lists for it (before the 2026-11-03 rotation); nothing else |
| `604DF4F5974F5A6B` | ML-DSA-65 | the two reports `KEYS.json` lists for it (before the 2026-11-03 rotation); nothing else |

If the page and this repository ever disagree, trust neither until EpochCore explains why. Keys change when EpochCore
rotates them (this list changes with them), and `--keys FILE` checks against a key file you downloaded from the page
instead of the one in this repository.

`KEYS.json` also says when each key signed. A key can carry `signs_from` (it signed nothing before), `retired_at` (it
signed nothing after, and stays listed so what it signed earlier keeps verifying), `stamps_from` (everything it signed
from then on carries a timestamp, below), `signed_only` (for a key that is retired or stamps what it signs: the
digests of everything it signed before `stamps_from`, or of everything it ever signed when it has none; nothing else
verifies under that key, whatever its date, unless it carries a timestamp from `stamps_from` on) and `revoked_at`
(nothing it signed verifies any more). The tool holds every signature to them: a report dated
outside its key's time fails, and so does anything signed by a revoked key. The pair retired on 2026-11-03 carries a
`signed_only` list today: it verifies the two reports named there and nothing else. Each result names where the key
stands today (`key_status`: `in use`, `not yet in use`, `retired` or `revoked`). A list the tool can't read for a key
(a field that isn't what it should be, or the key named twice) verifies nothing under that key. A date inside a report
is set by whoever signed it, so always check against the current list from the page, not an old copy.

A key can also say what it is for: `use` is `["report"]`, `["release"]` or both, and a key without it signs both, as
every key did at first. A release under a key for reports only fails, and a report under a key for releases only,
whatever else is in order. `also_signed` lists what a key signed outside its use before EpochCore split the two: the
releases one pair signed while it signed everything. Those keep verifying.

It is this tool that holds a signature to those rules, not the list by itself. A copy of the tool from before the list
carried a rule reads the list and passes over that rule. So bring your copy up to date before you check (`git pull`,
then `npm ci`): the tool should be at least as new as the list.

## Timestamps

A signature may carry a timestamp from an outside timestamp authority (RFC 3161): that authority's signed record that
the signature existed at its time. The date inside a report is set by whoever signs it; the time in a timestamp is
not. `verify` checks each one against the authorities `KEYS.json` names (`timestamp_authorities`: an address and a
root certificate each) and prints its time and the name on the certificate that signed it (`stamped_at`,
`stamped_by`). One that does not check out counts as none, and the result says why (`stamp_problem`).

Where a timestamp decides the result: under a key that says `stamps_from`, a signature dated from then on fails
without one. And under a retired key, a timestamp from before it retired is what lets a signature verify, while one
from after fails it, whatever date the report carries.

`export-openssl` also writes each token (`ed25519.tsr`, `ml-dsa-87.tsr`) and the authorities' roots
(`tsa-roots.pem`), and `openssl ts -verify -data ed25519.sig -in ed25519.tsr -token_in -CAfile tsa-roots.pem` checks
one without this code. A timestamp authority is sent the SHA-256 of a signature and nothing of the report. Not
checked: whether the authority has since revoked the certificate that signed a token.

A report signed before EpochCore named an authority carries no timestamp and verifies as it always did.

## The IBM job a report names

A report can say that IBM Heron random bytes were mixed into its post-quantum signature's randomness, and name the IBM
job (`signing_entropy`). No signature can show what randomness it used, so that is EpochCore's statement and stays one.
What you can check is narrower. Such a report carries `qrng_commit`, the SHA-256 of the 32 bytes it drew, and
EpochCore's storage service publishes a record of each IBM job when the job is deposited, with the SHA-256 of each of
its 32-byte takes. The record began on 2026-12-05: a job deposited before then has none, and for a report that drew
from one the tool says the record couldn't be fetched. Have the tool fetch the record and hold the report to it:

```
node src/cli.mjs verify report.json --qrng-fetch
```

It asks `https://pqc.epochcoreqcs.com/pqc/qrng/jobs/<job id>.json` for the job the report names, and nothing else.
`qrng.ok` is true only if the record is that job's, on the machine the report names, deposited before the report
existed, and the report's bytes are one of its takes and have left the pool. When the report existed is the time of a
timestamp on its signature when it carries one (`report_time_from` is then `timestamp`), and otherwise the date the
report carries, which whoever signs it sets (`report`).

`--qrng-job job.json` holds the report to a record you saved earlier instead. That answer is only as good as where
the file came from: the tool can't tell a saved record from a made-up one, and says `record_from: "a file"`.

A pass shows that, by EpochCore's own record, the bytes were deposited before the report's timestamp, or before the
date the report carries when it has no timestamp. The record and its time are EpochCore's, and so is a date the
report carries; only a timestamp's time is somebody else's. It does not show that the bytes came from IBM's machine,
or that they were mixed in. Reports signed before the commitment existed have
none, and nothing rests on it either way: the other half of the signing randomness comes from the signer's own
generator and is full strength alone.

## What is signed

```
body    = the report without its "signatures" field
digest  = lowercase hex SHA-256 of the RFC 8785 canonical JSON of body (UTF-8)
message = "qshield-proof-report-v1:" + digest            (a release: "qshield-collector-release-v1:" + digest)
```

Ed25519 (RFC 8032) and ML-DSA (FIPS 204, empty context) each sign `message`. The different prefixes keep a report
signature from ever passing as a release signature. The cryptography is the audited
[noble](https://paulmillr.com/noble/) libraries.

## Where this code comes from

`src/report.mjs`, `src/release.mjs`, `src/timestamp.mjs` and `src/jcs.mjs` are unchanged copies of the modules
EpochCore's Q-Shield uses to sign and check reports, so what this repository checks is exactly what Q-Shield signs. `report.mjs` and `release.mjs`
also hold the signing functions Q-Shield calls; without EpochCore's private keys they can only make signatures that
fail against the published keys. `SOURCE.txt` names the Q-Shield commit these files were exported from.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
