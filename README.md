# pylock-provenance

Checks every PyPI file in a `uv.lock` or `pylock.toml` for an attestation, verifies it, and fails when a
package **lost** its attestation or **changed publisher** since the releases before it.

Since late 2024 PyPI stores [PEP 740 attestations](https://peps.python.org/pep-0740/): a Sigstore
signature over each uploaded file, made by the CI workflow that published it. The interesting signal
isn't whether a package has one. Most don't. It's when a project that used to publish from
`example/project`'s `release.yml` puts out a release with no attestation, or one signed by a
different repository. That's what a stolen PyPI token looks like from the outside.

```text
$ node src/cli.ts uv.lock        # Flask's
lost     watchfiles 1.2.0                     no attestation; 1.0.4 was attested by GitHub samuelcolvin/watchfiles ci.yml
none     itsdangerous 2.2.0                   never attested
ok       urllib3 2.7.0                        GitHub urllib3/urllib3 publish.yml
...
78 from PyPI: 0 invalid, 0 changed, 2 lost, 0 partial, 37 none, 39 ok; 1 skipped.
```

## What it checks

For each package from `https://pypi.org/simple` in the lock:

1. **The files are PyPI's.** Every locked sha256 must be one PyPI lists for that release.
2. **Each locked file's attestation**, from PyPI's [Integrity API](https://docs.pypi.org/api/integrity/):
   - it signs exactly that file name and sha256;
   - Sigstore's verifier accepts it: certificate chain to Sigstore's root, the transparency log
     entry, the signature;
   - the certificate's identity is the publisher PyPI names (for GitHub, the repository and workflow
     file; GitLab and Google too).
3. **The five releases before it** (uploaded earlier and numbered lower), for their publisher. These are read, not verified: they
   are the baseline.

| Status | Fails | Means |
|---|---|---|
| `invalid` | yes | a file isn't PyPI's, or its attestation doesn't verify or names someone else |
| `changed` | yes | signed by a different publisher than the last attested release, or two in one release |
| `lost` | yes | no attestation, but an earlier release had one |
| `partial` | yes | some locked files attested, others not |
| `none` | no | never attested |
| `ok` | no | every locked file attested by the same publisher as before |

If no locked file of a release is attested but another file of the same release is, that's `partial`
too: a stolen token can add one unattested wheel to an attested release, and a lock may pin only that.
GitHub identities are read from the certificate's Build Config URI, so a publish job that calls a
shared reusable workflow still matches.

Packages from other indexes, git, paths or editable installs, and entries with no version or no files,
are listed as skipped; skipping never fails the run. Exit 1 if anything failed, 2 if the lock couldn't
be read or PyPI couldn't be reached after retries (nothing is printed then); `--json` prints everything.

## Use it

```sh
npm ci
node src/cli.ts uv.lock          # or pylock.toml, pylock.<name>.toml
```

In a workflow:

```yaml
- uses: Urthella/pylock-provenance@main   # pin a commit SHA in real use
  with:
    lock: uv.lock
```

It needs Node 24 (the action installs it, which also changes Node for later steps in that job) and
reaches pypi.org and Sigstore's TUF mirror. It never runs Python and never downloads the packages
themselves: the lock's hashes are compared with the ones PyPI lists.

## On real locks

Five projects' `uv.lock`, as their default branches had them on 2026-12-07:

| Project (lock commit) | From PyPI | ok | none | lost | changed | invalid | Time |
|---|---|---|---|---|---|---|---|
| pallets/flask (7689f98) | 78 | 39 | 37 | 2 | 0 | 0 | 20 s |
| fastapi/fastapi (2623651) | 166 | 62 | 101 | 3 | 0 | 0 | 46 s |
| pydantic/pydantic (81b1141) | 164 | 62 | 102 | 0 | 0 | 0 | 38 s |
| openai/openai-agents-python (e909183) | 213 | 72 | 138 | 3 | 0 | 0 | 59 s |
| astral-sh/uv (f213d1e) | 101 | 48 | 52 | 0 | 1 | 0 | 18 s |

About 40% of locked packages are attested, and every one of those verified. Each flag was checked by
hand, release by release:

- **lost, 6 packages:** annotated-doc (attested at 0.0.4, not since), dirty-equals (0.9.0, not since),
  httpx2 and httpcore2 (attested at 2.10.0, not from 2.11.0 to 2.16.0, attested again from 2.16.1),
  roman-numerals-py (attested at 3.1.0; 4.x is a deprecation shim pointing to roman-numerals), and
  watchfiles (attested at 1.0.4, not in the five releases since, up to 1.3.0). Publishing stopped
  producing attestations. Nothing here suggests an attack; why it stopped is for the maintainers to
  say, not this tool.
- **changed, 1:** mkdocs-redirects 1.2.2 was published from `mkdocs/mkdocs-redirects`, 1.2.3 from
  `ProperDocs/mkdocs-redirects`, a repository created in March 2026 that isn't a fork; the project's
  PyPI links now point to ProperDocs. A move like that is what a person should confirm, once.

The first runs found two false alarms, both fixed with tests: a websockets wheel whose attestation
names the same tags in another order, and sqlalchemy 2.0.52 compared with 2.1.0b3, a newer series
that was attested and uploaded earlier.

## What it doesn't tell you

- **`lost` and `changed` aren't proof of an attack.** Projects move CI, rename repositories, retire a
  package for a new name. None of the flags above looked like more than that. It's the thing to look at, not a
  verdict.
- **`none` is most of PyPI.** A never-attested package can be fine; this tool has nothing to say
  about it.
- **The baseline is unverified and short.** Five earlier releases, publishers as PyPI reports them.
  A project whose last five releases were all made by an attacker looks consistent, and `lost`
  turns into `none` once five releases in a row have no attestation (watchfiles is one release away).
- **A package moved to another index is skipped, not failed.** Read the skipped list in a review.
- **`pylock.toml`'s `attestation-identities` isn't read yet.** The lock can name the expected publisher
  itself; this tool compares with PyPI's history instead.
- **It trusts PyPI for the file list.** It checks the lock against PyPI, not PyPI against itself.
- **Other publisher kinds** (ActiveState, for example) come out `invalid`, because their identity
  isn't checked yet.

## Prior work

PyPI shows attestations on each release's page, and since November 2026 in a security tab. [`pypi-attestations`](https://github.com/pypi/pypi-attestations)
verifies one file against an expected repository. [uv](https://docs.astral.sh/uv/) uploads
attestations when publishing. This is the lock-wide version: every dependency, with each one compared
to its own history, as a CI check. The same check for Rust crates is
[cargo-trustpub](https://github.com/Urthella/cargo-trustpub).

## Checked

27 tests: the lock readers on both formats, attestation checks on a recorded urllib3 attestation
(another file's hash, another repository, another workflow, a failing signature), the statuses, and
history from a fake index. CI also runs the action against the real PyPI and Sigstore.

MIT
