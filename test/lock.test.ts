import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { readLock } from "../src/lock.ts";

const fixture = (f: string) => readFileSync(new URL(`fixtures/${f}`, import.meta.url), "utf8");
const urllib3 = {
  name: "urllib3",
  version: "2.5.0",
  files: [
    { filename: "urllib3-2.5.0.tar.gz", sha256: "3fc47733c7e419d4bc3f6b3dc2b4f890bb743906a30d56ba4a5bfa4bbff92760" },
    { filename: "urllib3-2.5.0-py3-none-any.whl", sha256: "e6b01673c0fa6a13e374b50871808eb3bf7046c4b125b216f6bf1cc604cff0dc" },
  ],
};

test("uv.lock: PyPI packages with every locked file, the rest skipped with a reason", () => {
  const lock = readLock(fixture("uv.lock"), "uv.lock");
  assert.deepEqual(lock.packages, [urllib3]);
  assert.deepEqual(lock.skipped, [
    { name: "demo", reason: "not from PyPI (editable)" },
    { name: "internal-lib", reason: "not from PyPI (https://pypi.example.com/simple)" },
    { name: "from-git", reason: "not from PyPI (git)" },
  ]);
});

test("pylock.toml reads the same", () => {
  const lock = readLock(fixture("pylock.toml"), "pylock.toml");
  assert.deepEqual(lock.packages, [urllib3]);
  assert.deepEqual(lock.skipped, [{ name: "local-thing", reason: "not from PyPI (directory)" }]);
});

test("the format is told from the file name, and an unknown one is an error", () => {
  assert.equal(readLock(fixture("pylock.toml"), "deps/pylock.dev.toml").packages.length, 1);
  assert.throws(() => readLock("", "requirements.txt"), /uv\.lock or pylock\.toml/);
});

test("a file without a sha256 is an error, not a silent pass", () => {
  const bad = fixture("uv.lock").replace('hash = "sha256:e6b0', 'hash = "md5:e6b0');
  assert.throws(() => readLock(bad, "uv.lock"), /urllib3 2\.5\.0: urllib3-2\.5\.0-py3-none-any\.whl has no sha256/);
});

test("Windows paths work", () => {
  assert.equal(readLock(fixture("uv.lock"), String.raw`C:\work\uv.lock`).packages.length, 1);
});

test("pylock.toml: no index but files on PyPI's host is PyPI; local files, no version or no files are skipped", () => {
  const text = `lock-version = "1.0"
created-by = "test"
[[packages]]
name = "urllib3"
version = "2.5.0"
[[packages.wheels]]
url = "https://files.pythonhosted.org/packages/a7/c2/x/urllib3-2.5.0-py3-none-any.whl"
hashes = { sha256 = "E6B01673C0FA6A13E374B50871808EB3BF7046C4B125B216F6BF1CC604CFF0DC" }
[[packages]]
name = "vendored"
version = "1.0"
[[packages.wheels]]
path = "./wheels/vendored-1.0-py3-none-any.whl"
hashes = { sha256 = "${"a".repeat(64)}" }
[[packages]]
name = "noversion"
index = "https://pypi.org/simple"
[[packages]]
name = "nofiles"
version = "1.0"
index = "https://pypi.org/simple"
marker = "sys_platform == 'win32'"
`;
  const lock = readLock(text, "pylock.toml");
  assert.deepEqual(lock.packages.map((p) => p.name), ["urllib3"]);
  assert.equal(lock.packages[0].files[0].sha256, urllib3.files[1].sha256);
  assert.deepEqual(lock.skipped, [
    { name: "vendored", reason: "not from PyPI (local file)" },
    { name: "noversion", reason: "no version in the lock" },
    { name: "nofiles", reason: "no files in the lock" },
  ]);
});
