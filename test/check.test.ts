import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { classify, checkFile, type Verifier } from "../src/check.ts";

const GH = "GitHub urllib3/urllib3 publish.yml";
const provenance = JSON.parse(readFileSync(new URL("fixtures/urllib3-2.5.0-wheel.provenance.json", import.meta.url), "utf8"));
const wheel = { filename: "urllib3-2.5.0-py3-none-any.whl", sha256: "e6b01673c0fa6a13e374b50871808eb3bf7046c4b125b216f6bf1cc604cff0dc" };
const signedBy = (san: string): Verifier => async () => ({ san, issuer: "https://token.actions.githubusercontent.com" });
const good = signedBy("https://github.com/urllib3/urllib3/.github/workflows/publish.yml@refs/tags/2.5.0");

test("a matching, verified attestation names its publisher", async () => {
  assert.deepEqual(await checkFile(provenance, wheel, good), { filename: wheel.filename, state: "attested", publisher: GH });
});

test("no provenance is 'none'", async () => {
  assert.deepEqual(await checkFile(null, wheel, good), { filename: wheel.filename, state: "none" });
});

test("an attestation for other bytes is invalid", async () => {
  const r = await checkFile(provenance, { ...wheel, sha256: "00".repeat(32) }, good);
  assert.equal(r.state, "invalid");
  assert.match(r.problem!, /signs sha256 e6b01673… for urllib3-2\.5\.0-py3-none-any\.whl, the lock has 0000/);
});

test("a certificate from another repo or workflow is invalid", async () => {
  for (const san of [
    "https://github.com/evil/urllib3/.github/workflows/publish.yml@refs/tags/2.5.0",
    "https://github.com/urllib3/urllib3/.github/workflows/other.yml@refs/tags/2.5.0",
  ]) {
    const r = await checkFile(provenance, wheel, signedBy(san));
    assert.equal(r.state, "invalid", san);
    assert.match(r.problem!, /certificate is for/);
  }
});

test("a signature that doesn't verify is invalid, with sigstore's reason", async () => {
  const r = await checkFile(provenance, wheel, async () => { throw new Error("signature verification failed"); });
  assert.deepEqual([r.state, r.problem], ["invalid", "signature verification failed"]);
});

const f = (state: "attested" | "none" | "invalid", publisher?: string) => ({ filename: "x", state, publisher, problem: state === "invalid" ? "bad" : undefined });

test("classify: same publisher as before is ok, first attested release is ok", () => {
  assert.equal(classify([f("attested", GH), f("attested", GH)], [{ version: "2.4.0", publisher: GH }]).status, "ok");
  assert.equal(classify([f("attested", GH)], [{ version: "2.4.0", publisher: null }]).status, "ok");
});

test("classify: a new publisher is 'changed' and names both", () => {
  const r = classify([f("attested", "GitHub evil/urllib3 publish.yml")], [{ version: "2.4.1", publisher: null }, { version: "2.4.0", publisher: GH }]);
  assert.equal(r.status, "changed");
  assert.match(r.detail, /2\.4\.0 was published by GitHub urllib3\/urllib3 publish\.yml, this one by GitHub evil\/urllib3 publish\.yml/);
});

test("classify: no attestation after attested releases is 'lost'", () => {
  const r = classify([f("none")], [{ version: "2.4.0", publisher: GH }]);
  assert.equal(r.status, "lost");
  assert.match(r.detail, /2\.4\.0 was attested by GitHub urllib3/);
});

test("classify: never attested is 'none'; some files only is 'partial'; any invalid is 'invalid'", () => {
  assert.equal(classify([f("none")], [{ version: "1.0", publisher: null }]).status, "none");
  assert.equal(classify([f("attested", GH), f("none")], []).status, "partial");
  assert.equal(classify([f("attested", GH), f("invalid")], []).status, "invalid");
});

test("classify: two publishers in one release is 'changed'", () => {
  assert.equal(classify([f("attested", GH), f("attested", "GitHub urllib3/urllib3 other.yml")], []).status, "changed");
});

test("wheel names match when only the order of compressed tags differs (seen on websockets 15.0.1)", async () => {
  const name = (n: string) => {
    const p = structuredClone(provenance);
    const a = p.attestation_bundles[0].attestations[0];
    const st = JSON.parse(Buffer.from(a.envelope.statement, "base64").toString());
    st.subject[0].name = n;
    a.envelope.statement = Buffer.from(JSON.stringify(st)).toString("base64");
    return p;
  };
  const locked = { ...wheel, filename: "urllib3-2.5.0-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl" };
  assert.equal((await checkFile(name("urllib3-2.5.0-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl"), locked, good)).state, "attested");
  assert.equal((await checkFile(name("urllib3-2.5.0-py3-none-manylinux2014_x86_64.whl"), locked, good)).state, "invalid");
  assert.equal((await checkFile(name("urllib3-2.5.1-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl"), locked, good)).state, "invalid");
});

test("a reusable workflow is judged by the certificate's Build Config URI, not its SAN", async () => {
  const reusable: Verifier = async () => ({
    san: "https://github.com/shared/workflows/.github/workflows/pypi.yml@refs/heads/main",
    issuer: "https://token.actions.githubusercontent.com",
    buildConfig: "https://github.com/urllib3/urllib3/.github/workflows/publish.yml@refs/tags/2.5.0",
  });
  assert.equal((await checkFile(provenance, wheel, reusable)).state, "attested");
  const other: Verifier = async () => ({ ...(await reusable({})), buildConfig: "https://github.com/evil/urllib3/.github/workflows/publish.yml@refs/tags/2.5.0" });
  assert.equal((await checkFile(provenance, wheel, other)).state, "invalid");
});

test("classify: publisher names differing only in case are the same publisher", () => {
  assert.equal(classify([f("attested", "GitHub Urllib3/urllib3 publish.yml")], [{ version: "2.4.0", publisher: GH }]).status, "ok");
});

test("derString reads short and long DER lengths", async () => {
  const { derString } = await import("../src/pypi.ts");
  assert.equal(derString(Buffer.from([0x0c, 2, 0x68, 0x69])), "hi");
  const long = "x".repeat(200);
  assert.equal(derString(Buffer.concat([Buffer.from([0x0c, 0x81, 200]), Buffer.from(long)])), long);
  assert.throws(() => derString(Buffer.from([0x04, 1, 0])), /not a UTF8String/);
});
