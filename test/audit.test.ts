import { test } from "node:test";
import assert from "node:assert/strict";
import { audit, type Pypi } from "../src/audit.ts";
import type { Provenance } from "../src/check.ts";

const sha = (c: string) => c.repeat(64);
const gh = (repo: string): Provenance => ({ attestation_bundles: [{ publisher: { kind: "GitHub", repository: repo, workflow: "release.yml" }, attestations: [{} as never] }] });

// A fake index: three releases of "pkg", the newest locked. Attestations are stubbed by checkFile below.
function index(provenance: Record<string, Provenance | null>, files = { "pkg-3.0-py3-none-any.whl": sha("c") }): Pypi {
  return {
    async project(name) {
      assert.equal(name, "pkg");
      return {
        "1.0": [{ filename: "pkg-1.0.tar.gz", sha256: sha("a"), uploaded: "2024-01-01T00:00:00Z" }],
        "2.0": [{ filename: "pkg-2.0-py3-none-any.whl", sha256: sha("b"), uploaded: "2025-01-01T00:00:00Z" }],
        "3.0": Object.entries(files).map(([filename, s]) => ({ filename, sha256: s, uploaded: "2026-01-01T00:00:00Z" })),
        "4.0": [{ filename: "pkg-4.0-py3-none-any.whl", sha256: sha("d"), uploaded: "2026-06-01T00:00:00Z" }],
      };
    },
    async provenance(_name, version, filename) {
      return provenance[`${version}/${filename}`] ?? null;
    },
  };
}
const lock = { packages: [{ name: "pkg", version: "3.0", files: [{ filename: "pkg-3.0-py3-none-any.whl", sha256: sha("c") }] }], skipped: [] };
// The verifier stub accepts whatever publisher the provenance names, so these tests are about history.
const check = async (p: Provenance | null, f: { filename: string }) =>
  p ? { filename: f.filename, state: "attested" as const, publisher: `GitHub ${p.attestation_bundles[0].publisher.repository} release.yml` } : { filename: f.filename, state: "none" as const };

test("history is the releases uploaded before the locked one, newest first; later ones are ignored", async () => {
  const pypi = index({ "3.0/pkg-3.0-py3-none-any.whl": gh("me/pkg"), "2.0/pkg-2.0-py3-none-any.whl": gh("evil/pkg"), "4.0/pkg-4.0-py3-none-any.whl": gh("me/pkg") });
  const [r] = (await audit(lock, { pypi, check })).results;
  assert.equal(r.status, "changed");
  assert.match(r.detail, /2\.0 was published by GitHub evil\/pkg/);
});

test("lost after attested releases", async () => {
  const pypi = index({ "1.0/pkg-1.0.tar.gz": gh("me/pkg") });
  assert.equal((await audit(lock, { pypi, check })).results[0].status, "lost");
});

test("a locked hash PyPI doesn't have for that version is invalid, before any attestation is read", async () => {
  const pypi = index({ "3.0/pkg-3.0-py3-none-any.whl": gh("me/pkg") }, { "pkg-3.0-py3-none-any.whl": sha("e") });
  const [r] = (await audit(lock, { pypi, check })).results;
  assert.equal(r.status, "invalid");
  assert.match(r.detail, /pkg-3\.0-py3-none-any\.whl: PyPI has no file with this sha256 in pkg 3\.0/);
});

test("a version PyPI doesn't list is invalid", async () => {
  const pypi = index({});
  const missing = { ...lock, packages: [{ ...lock.packages[0], version: "9.9" }] };
  assert.match((await audit(missing, { pypi, check })).results[0].detail, /PyPI has no release 9\.9/);
});

test("a newer series uploaded earlier isn't the baseline (sqlalchemy 2.1.0b3 before 2.0.52)", async () => {
  const pypi: Pypi = {
    async project() {
      return {
        "2.0.51": [{ filename: "pkg-2.0.51.tar.gz", sha256: sha("a"), uploaded: "2026-06-15T00:00:00Z" }],
        "2.1.0b3": [{ filename: "pkg-2.1.0b3.tar.gz", sha256: sha("b"), uploaded: "2026-06-27T00:00:00Z" }],
        "2.0.52": [{ filename: "pkg-2.0.52.tar.gz", sha256: sha("c"), uploaded: "2026-07-01T00:00:00Z" }],
      };
    },
    async provenance(_n, version) {
      return version === "2.1.0b3" ? gh("me/pkg") : null;
    },
  };
  const locked = { packages: [{ name: "pkg", version: "2.0.52", files: [{ filename: "pkg-2.0.52.tar.gz", sha256: sha("c") }] }], skipped: [] };
  assert.equal((await audit(locked, { pypi, check })).results[0].status, "none");
});

test("locking only an unattested file of an attested release is 'partial'", async () => {
  const files = { "pkg-3.0-py3-none-any.whl": sha("c"), "pkg-3.0-cp312-win_amd64.whl": sha("f") };
  const pypi = index({ "3.0/pkg-3.0-py3-none-any.whl": gh("me/pkg") }, files);
  const only = { ...lock, packages: [{ name: "pkg", version: "3.0", files: [{ filename: "pkg-3.0-cp312-win_amd64.whl", sha256: sha("f") }] }] };
  const [r] = (await audit(only, { pypi, check })).results;
  assert.equal(r.status, "partial");
  assert.match(r.detail, /other files of this release are attested by GitHub me\/pkg/);
});

test("a locked hash must belong to that file name, not just to the release", async () => {
  const files = { "pkg-3.0-py3-none-any.whl": sha("c"), "pkg-3.0.tar.gz": sha("f") };
  const pypi = index({}, files);
  const swapped = { ...lock, packages: [{ name: "pkg", version: "3.0", files: [{ filename: "pkg-3.0.tar.gz", sha256: sha("c") }] }] };
  assert.equal((await audit(swapped, { pypi, check })).results[0].status, "invalid");
});
