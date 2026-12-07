import { readFileSync } from "node:fs";
import { audit } from "./audit.ts";
import { checkFile } from "./check.ts";
import { readLock } from "./lock.ts";
import { pypi, sigstore } from "./pypi.ts";

const FAIL = new Set(["lost", "changed", "partial", "invalid"]);
const ORDER = ["invalid", "changed", "lost", "partial", "none", "ok"];

async function main(argv: string[]): Promise<number> {
  const json = argv.includes("--json");
  const files = argv.filter((a) => a !== "--json");
  if (files.length !== 1) throw new Error("usage: node src/cli.ts uv.lock|pylock.toml [--json]");
  const lock = readLock(readFileSync(files[0], "utf8"), files[0]);
  const { results, skipped } = await audit(lock, { pypi, check: (p, f) => checkFile(p, f, sigstore) });
  results.sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status) || a.name.localeCompare(b.name));

  if (json) console.log(JSON.stringify({ results, skipped }, null, 2));
  else {
    for (const r of results) console.log(`${r.status.padEnd(8)} ${`${r.name} ${r.version}`.padEnd(36)} ${r.detail}`);
    for (const s of skipped) console.log(`${"skipped".padEnd(8)} ${s.name.padEnd(36)} ${s.reason}`);
    const count = (s: string) => results.filter((r) => r.status === s).length;
    console.log(`\n${results.length} from PyPI: ${ORDER.map((s) => `${count(s)} ${s}`).join(", ")}; ${skipped.length} skipped.`);
  }
  return results.some((r) => FAIL.has(r.status)) ? 1 : 0;
}

main(process.argv.slice(2)).then(
  (code) => (process.exitCode = code),
  (e) => {
    console.error(`pylock-provenance: ${(e as Error).message}`);
    process.exitCode = 2;
  },
);
