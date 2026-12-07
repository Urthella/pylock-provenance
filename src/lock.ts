import { parse } from "smol-toml";

export type LockedFile = { filename: string; sha256: string };
export type Package = { name: string; version: string; files: LockedFile[] };
export type Lock = { packages: Package[]; skipped: { name: string; reason: string }[] };

const PYPI = "https://pypi.org/simple";
type Table = Record<string, any>;

/** Reads uv.lock or pylock.toml (PEP 751); which one is told from the file name. */
export function readLock(text: string, path: string): Lock {
  const base = path.split(/[\\/]/).pop()!;
  if (base === "uv.lock") return collect((parse(text).package ?? []) as Table[], uvEntry);
  if (/^pylock\.([^.]+\.)?toml$/.test(base)) return collect((parse(text).packages ?? []) as Table[], pylockEntry);
  throw new Error(`${path}: expected uv.lock or pylock.toml`);
}

type Entry = { index?: string; other?: string; files: { url: string; filename?: string; sha256?: string }[] };

function uvEntry(p: Table): Entry {
  const source = (p.source ?? {}) as Table;
  const files = [p.sdist, ...(p.wheels ?? [])].filter(Boolean).map((f: Table) => {
    const [algo, hex] = String(f.hash ?? "").split(":");
    return { url: f.url as string, sha256: algo === "sha256" ? hex : undefined };
  });
  return { index: source.registry, other: Object.keys(source)[0], files };
}

function pylockEntry(p: Table): Entry {
  const raw = [p.sdist, ...(p.wheels ?? [])].filter(Boolean) as Table[];
  const other = ["vcs", "directory", "archive"].find((k) => k in p) ?? (raw.some((f) => !f.url) ? "local file" : undefined);
  if (other) return { other, files: [] };
  const files = raw.map((f) => ({ url: f.url as string, filename: f.name as string | undefined, sha256: f.hashes?.sha256 as string | undefined }));
  // PEP 751 makes index optional; files served from PyPI's file host are PyPI's.
  const onPypi = files.length > 0 && files.every((f) => new URL(f.url).host === "files.pythonhosted.org");
  return { index: p.index ?? (onPypi ? PYPI : undefined), files };
}

function collect(entries: Table[], read: (p: Table) => Entry): Lock {
  const lock: Lock = { packages: [], skipped: [] };
  for (const p of entries) {
    const e = read(p);
    if (e.index?.replace(/\/$/, "") !== PYPI) {
      lock.skipped.push({ name: p.name, reason: `not from PyPI (${e.index ?? e.other ?? "unknown source"})` });
      continue;
    }
    if (!p.version || !e.files.length) {
      lock.skipped.push({ name: p.name, reason: p.version ? "no files in the lock" : "no version in the lock" });
      continue;
    }
    const files = e.files.map((f) => {
      const filename = f.filename ?? decodeURIComponent(new URL(f.url).pathname.split("/").pop()!);
      if (!f.sha256) throw new Error(`${p.name} ${p.version}: ${filename} has no sha256`);
      return { filename, sha256: f.sha256.toLowerCase() };
    });
    lock.packages.push({ name: p.name, version: p.version, files });
  }
  return lock;
}
