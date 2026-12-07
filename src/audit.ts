import { classify, publisherName, sameFile, type FileResult, type Provenance, type Status } from "./check.ts";
import type { Lock, LockedFile } from "./lock.ts";

export type IndexFile = { filename: string; sha256: string; uploaded: string };
export interface Pypi {
  /** Every release of a project: version -> its files. */
  project(name: string): Promise<Record<string, IndexFile[]>>;
  /** The Integrity API's provenance for one file, or null if it has none. */
  provenance(name: string, version: string, filename: string): Promise<Provenance | null>;
}
export type Check = (provenance: Provenance | null, file: LockedFile) => Promise<FileResult>;
export type Result = { name: string; version: string; status: Status; detail: string; files: number };

const HISTORY = 5; // releases before the locked one to compare publishers with

/** Whether release a's numbers come before b's: 2.0.51 < 2.0.52 < 2.1.0b3. */
// shortcut: compares only PEP 440's leading release numbers, so 2.1.0b3 and 2.1.0 tie and count as not below; enough to keep a newer series out of the baseline.
function below(a: string, b: string): boolean {
  const nums = (v: string) => (v.match(/^\d+(\.\d+)*/)?.[0] ?? "0").split(".").map(Number);
  const [x, y] = [nums(a), nums(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}

export async function audit(lock: Lock, { pypi, check, concurrency = 8 }: { pypi: Pypi; check: Check; concurrency?: number }) {
  const results: Result[] = new Array(lock.packages.length);
  let next = 0;
  const worker = async () => {
    while (next < lock.packages.length) {
      const i = next++;
      const p = lock.packages[i];
      const { status, detail } = await checkRelease(p.name, p.version, p.files, pypi, check);
      results[i] = { name: p.name, version: p.version, status, detail, files: p.files.length };
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return { results, skipped: lock.skipped };
}

async function checkRelease(name: string, version: string, files: LockedFile[], pypi: Pypi, check: Check) {
  const releases = await pypi.project(name);
  const listed = releases[version];
  if (!listed?.length) return { status: "invalid" as const, detail: `PyPI has no release ${version}` };
  for (const f of files)
    if (!listed.some((l) => l.sha256 === f.sha256 && sameFile(l.filename, f.filename)))
      return { status: "invalid" as const, detail: `${f.filename}: PyPI has no file with this sha256 in ${name} ${version}` };

  const results = await Promise.all(files.map(async (f) => check(await pypi.provenance(name, version, f.filename), f)));

  // A stolen token can add one unattested file to an attested release; a lock that pins only that file would otherwise look never attested.
  if (!results.some((r) => r.state !== "none")) {
    const sibling = listed.find((l) => !files.some((f) => f.sha256 === l.sha256));
    const p = sibling && (await pypi.provenance(name, version, sibling.filename))?.attestation_bundles.find((b) => b.attestations.length)?.publisher;
    if (p) return { status: "partial" as const, detail: `the locked files have no attestation, other files of this release are attested by ${publisherName(p)}` };
  }

  const first = (fs: IndexFile[]) => fs.map((f) => f.uploaded).sort()[0];
  const lockedAt = first(listed);
  const earlier = Object.entries(releases)
    .filter(([v, fs]) => v !== version && fs.length && first(fs) < lockedAt && below(v, version))
    .sort(([, a], [, b]) => (first(a) < first(b) ? 1 : -1))
    .slice(0, HISTORY);
  // The history's attestations are read for their publisher, not verified: they are a baseline, not the thing checked.
  const history = await Promise.all(
    earlier.map(async ([v, fs]) => {
      const pick = fs.find((f) => f.filename.endsWith(".whl")) ?? fs[0];
      const prov = await pypi.provenance(name, v, pick.filename);
      const p = prov?.attestation_bundles.find((b) => b.attestations.length)?.publisher;
      return { version: v, publisher: p ? publisherName(p) : null };
    }),
  );
  return classify(results, history);
}
