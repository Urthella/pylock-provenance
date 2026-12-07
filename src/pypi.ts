import { verify } from "sigstore";
import type { IndexFile, Pypi } from "./audit.ts";
import type { Provenance, Verifier } from "./check.ts";

const HEADERS = { "user-agent": "pylock-provenance (+https://github.com/Urthella/pylock-provenance)" };

// At most this many requests in flight, however many packages and files are being checked.
let free = 16;
const waiting: (() => void)[] = [];

async function get(url: string, accept: string): Promise<Response> {
  if (free > 0) free--;
  else await new Promise<void>((ok) => waiting.push(ok));
  try {
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await fetch(url, { headers: { ...HEADERS, accept } });
        if ((r.status !== 429 && r.status < 500) || attempt === 3) return r;
      } catch (e) {
        if (attempt === 3) throw new Error(`${url}: ${(e as { cause?: { code?: string } }).cause?.code ?? (e as Error).message}`);
      }
      await new Promise((ok) => setTimeout(ok, 1000 * 2 ** attempt));
    }
  } finally {
    const next = waiting.shift();
    if (next) next();
    else free++;
  }
}

export const pypi: Pypi = {
  async project(name) {
    const r = await get(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`, "application/json");
    if (!r.ok) throw new Error(`PyPI ${r.status} for ${name}`);
    const releases = ((await r.json()) as { releases: Record<string, { filename: string; digests: { sha256: string }; upload_time_iso_8601: string }[]> }).releases;
    return Object.fromEntries(
      Object.entries(releases).map(([v, fs]) => [v, fs.map((f): IndexFile => ({ filename: f.filename, sha256: f.digests.sha256, uploaded: f.upload_time_iso_8601 }))]),
    );
  },
  async provenance(name, version, filename) {
    const url = `https://pypi.org/integrity/${encodeURIComponent(name)}/${encodeURIComponent(version)}/${encodeURIComponent(filename)}/provenance`;
    const r = await get(url, "application/vnd.pypi.integrity.v1+json");
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`PyPI ${r.status} for ${url}`);
    return (await r.json()) as Provenance;
  },
};

/** Sigstore's own verifier: certificate chain to Fulcio's root, the Rekor entry, and the signature. */
export const sigstore: Verifier = async (bundle) => {
  const signer = await verify(bundle as Parameters<typeof verify>[0]);
  const config = signer.identity?.oids?.find((o) => o.oid?.id.join(".") === "1.3.6.1.4.1.57264.1.18")?.value;
  return {
    san: signer.identity?.subjectAlternativeName ?? "",
    issuer: signer.identity?.extensions?.issuer ?? "",
    buildConfig: config ? derString(Buffer.from(config)) : undefined,
  };
};

/** The text of a DER UTF8String, which is how Fulcio stores its extensions. */
export function derString(der: Buffer): string {
  if (der[0] !== 0x0c) throw new Error("certificate extension is not a UTF8String");
  let len = der[1];
  let start = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = der.subarray(2, 2 + n).reduce((a, b) => a * 256 + b, 0);
    start = 2 + n;
  }
  return der.subarray(start, start + len).toString("utf8");
}
