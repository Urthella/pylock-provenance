import type { LockedFile } from "./lock.ts";

/** Verifies a Sigstore bundle and returns the signing certificate's identity, or throws. */
export type Verifier = (bundle: object) => Promise<Identity>;
/** buildConfig is Fulcio's Build Config URI (OID 1.3.6.1.4.1.57264.1.18): the workflow that was run, even when the SAN names a reusable one. */
export type Identity = { san: string; issuer: string; buildConfig?: string };

export type FileResult = { filename: string; state: "attested" | "none" | "invalid"; publisher?: string; problem?: string };
export type Status = "ok" | "none" | "lost" | "changed" | "partial" | "invalid";

type Publisher = { kind: string; repository?: string; workflow?: string; workflow_filepath?: string; email?: string };
type Attestation = { envelope: { statement: string; signature: string }; verification_material: { certificate: string; transparency_entries: object[] } };
export type Provenance = { attestation_bundles: { publisher: Publisher; attestations: Attestation[] }[] };

export function publisherName(p: Publisher): string {
  if (p.kind === "GitHub") return `GitHub ${p.repository} ${p.workflow}`;
  if (p.kind === "GitLab") return `GitLab ${p.repository} ${p.workflow_filepath}`;
  if (p.kind === "Google") return `Google ${p.email}`;
  return `${p.kind} ${JSON.stringify(p)}`;
}

/** A wheel name with each compressed tag set sorted, so py3.py2 and py2.py3 compare equal. */
export function sameFile(a: string, b: string): boolean {
  const norm = (n: string) => (n.endsWith(".whl") ? n.slice(0, -4).split("-").map((part, i, all) => (i >= all.length - 3 ? part.split(".").sort().join(".") : part)).join("-") : n);
  return norm(a) === norm(b);
}

/** Whether a certificate identity is the one PyPI says published the file. */
function sameIdentity(p: Publisher, { san, issuer, buildConfig }: Identity): boolean {
  const s = san.toLowerCase();
  if (p.kind === "GitHub")
    return issuer === "https://token.actions.githubusercontent.com" && (buildConfig ?? san).toLowerCase().startsWith(`https://github.com/${p.repository}/.github/workflows/${p.workflow}@`.toLowerCase());
  if (p.kind === "GitLab")
    return issuer === "https://gitlab.com" && s.startsWith(`https://gitlab.com/${p.repository}//${p.workflow_filepath}@`.toLowerCase());
  if (p.kind === "Google") return issuer === "https://accounts.google.com" && s === p.email?.toLowerCase();
  return false; // shortcut: other publisher kinds count as invalid until someone needs them
}

export async function checkFile(provenance: Provenance | null, file: LockedFile, verify: Verifier): Promise<FileResult> {
  const { filename } = file;
  const bundles = provenance?.attestation_bundles ?? [];
  if (!bundles.some((b) => b.attestations.length)) return { filename, state: "none" };
  const publishers = new Set<string>();
  for (const { publisher, attestations } of bundles) {
    for (const a of attestations) {
      const statement = JSON.parse(Buffer.from(a.envelope.statement, "base64").toString("utf8"));
      const subject = statement.subject?.[0] ?? {};
      const signed = String(subject.digest?.sha256 ?? "");
      if (statement.subject?.length !== 1 || !sameFile(String(subject.name), filename) || signed !== file.sha256)
        return { filename, state: "invalid", problem: `the attestation signs sha256 ${signed.slice(0, 8)}… for ${subject.name}, the lock has ${file.sha256.slice(0, 8)}… for ${filename}` };
      let id;
      try {
        id = await verify({
          mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
          verificationMaterial: { certificate: { rawBytes: a.verification_material.certificate }, tlogEntries: a.verification_material.transparency_entries },
          dsseEnvelope: { payload: a.envelope.statement, payloadType: "application/vnd.in-toto+json", signatures: [{ sig: a.envelope.signature }] },
        });
      } catch (e) {
        return { filename, state: "invalid", problem: (e as Error).message };
      }
      if (!sameIdentity(publisher, id))
        return { filename, state: "invalid", problem: `the certificate is for ${id.buildConfig ?? id.san}, PyPI names ${publisherName(publisher)}` };
      publishers.add(publisherName(publisher));
    }
  }
  return { filename, state: "attested", publisher: [...publishers].join(" + ") };
}

/** Judges one locked release from its files and the releases before it, newest first. */
export function classify(files: FileResult[], history: { version: string; publisher: string | null }[]): { status: Status; detail: string } {
  const bad = files.find((f) => f.state === "invalid");
  if (bad) return { status: "invalid", detail: `${bad.filename}: ${bad.problem}` };
  const last = history.find((h) => h.publisher);
  const attested = files.filter((f) => f.state === "attested");
  if (!attested.length)
    return last ? { status: "lost", detail: `no attestation; ${last.version} was attested by ${last.publisher}` } : { status: "none", detail: "never attested" };
  if (attested.length < files.length)
    return { status: "partial", detail: `${files.length - attested.length} of ${files.length} files have no attestation: ${files.filter((f) => f.state === "none").map((f) => f.filename).join(", ")}` };
  // GitHub treats owner and repository names case-insensitively, so publishers are compared that way.
  const publishers = [...new Map(attested.map((f) => [f.publisher!.toLowerCase(), f.publisher!])).values()];
  if (publishers.length > 1) return { status: "changed", detail: `files in this release name different publishers: ${publishers.join("; ")}` };
  if (last && last.publisher!.toLowerCase() !== publishers[0].toLowerCase())
    return { status: "changed", detail: `${last.version} was published by ${last.publisher}, this one by ${publishers[0]}` };
  return { status: "ok", detail: publishers[0] };
}
