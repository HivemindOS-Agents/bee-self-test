#!/usr/bin/env node
// B-64b (8 Dec 2026 dev update): the host's signature for a commit that changes this repository's harness
// (.github/, scripts/, lift/<task>/tasks.json, held-out.json, held-out/). Stage the commit first, then
//
//   passbook run --reason "sign a bee-self-test commit" --only AUDIT_SIGNING_KEY -- node scripts/host_commit_sign.mjs
//
// prints the one trailer line, `Lab-Host-Sig: <key id> <signature>`, to put at the end of the commit message
// (git commit -m "<subject>" -m "<that line>"). It signs HivemindOS core agent-host-sig.ts agentHostCommitText over
// the staged guarded paths and their blobs; scripts/host_commit_sig.py checks it. The key is the Evidence Lab key
// (PKCS#8, base64, in AUDIT_SIGNING_KEY); it is read from the environment only, never printed or written, and a key
// whose public half is not the README's current Lab key signs nothing (exit 2).
//
//   node scripts/host_commit_sign.mjs --text [--repo DIR]   # the text that would be signed, no key needed
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HOME = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoAt = process.argv.indexOf("--repo");
const ROOT = repoAt > 0 ? process.argv[repoAt + 1] : HOME;
const GUARDED = /^(?:\.github\/|scripts\/|lift\/[^/]+\/(?:tasks\.json$|held-out\.json$|held-out\/))/;
const ZERO = "0".repeat(40);
const fail = (why) => { process.stderr.write(`host_commit_sign: ${why}\n`); process.exit(2); };

const raw = execFileSync("git", ["-C", ROOT, "diff", "--cached", "--raw", "--no-abbrev", "-z", "--no-renames"], { encoding: "utf8" }).split("\0");
const lines = new Set();
for (let i = 0; i + 1 < raw.length; i += 2) {
  const meta = raw[i].trim().split(/\s+/), path = raw[i + 1];
  if (meta.length >= 5 && GUARDED.test(path)) lines.add(`${path} ${meta[3] === ZERO ? "-" : meta[3]}`);
}
if (!lines.size) fail("nothing staged under .github/, scripts/ or a lift task's files: no signature is needed");
if ([...lines].some((l) => /[\r\n]/.test(l))) fail("a staged path holds a line break");
const text = ["hiveos-host-sig-v1", "bee-self-test-commit", ...[...lines].sort()].join("\n");
if (process.argv.includes("--text")) { process.stdout.write(text + "\n"); process.exit(0); }

const readme = readFileSync(join(HOME, "README.md"), "utf8");
const m = /Evidence Lab signing key.*?key id `([0-9a-f]{16})`.*?public key `([A-Za-z0-9+/]{43}=)`/s.exec(readme);
if (!m) fail("the README names no Evidence Lab signing key");
const [, keyid, published] = m;
if (createHash("sha256").update(published).digest("hex").slice(0, 16) !== keyid) fail("the README's key id is not the sha256 of its key");
const secret = process.env.AUDIT_SIGNING_KEY;
if (!secret) fail("AUDIT_SIGNING_KEY is not in the environment (run this through passbook run --only AUDIT_SIGNING_KEY)");
let key;
try { key = createPrivateKey({ key: Buffer.from(secret.replace(/\s+/g, ""), "base64"), format: "der", type: "pkcs8" }); } catch { fail("AUDIT_SIGNING_KEY does not read as a PKCS#8 Ed25519 key"); }
const x = Buffer.from(createPublicKey(key).export({ format: "jwk" }).x, "base64url").toString("base64");
if (x !== published) fail("AUDIT_SIGNING_KEY is not the README's current Lab key; nothing is signed");
process.stdout.write(`Lab-Host-Sig: ${keyid} ${sign(null, Buffer.from(text), key).toString("base64")}\n`);
