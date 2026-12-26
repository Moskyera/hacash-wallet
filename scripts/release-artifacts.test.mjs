import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "hpay-package-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = (name, data) => {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, data);
  };
  file("apps/desktop/src-tauri/tauri.conf.json", '{"version":"2.3.4"}');
  mkdirSync(join(root, "scripts"));
  copyFileSync(new URL("./release-artifacts.mjs", import.meta.url), join(root, "scripts/release-artifacts.mjs"));
  const pe = Buffer.alloc(512);
  pe.write("MZ");
  pe.writeUInt32LE(128, 0x3c);
  pe.write("PE", 128);
  pe.writeUInt16LE(0x8664, 132);
  const elf = Buffer.alloc(64);
  elf.write("\x7fELF\x02\x01");
  elf.writeUInt16LE(62, 18);
  file("target/release/hacash-wallet.exe", pe);
  file("target/release/bundle/msi/HPAY_2.3.4_x64.msi", Buffer.from("d0cf11e0a1b11ae1", "hex"));
  file("target/hpay-windows/HPAY-2.3.4-Windows-x64-Light-setup.exe", Buffer.concat([pe, Buffer.from("light")]));
  file("target/hpay-windows/HPAY-2.3.4-Windows-x64-Full-setup.exe", Buffer.concat([pe, Buffer.from("full")]));
  const prefix = "dist/hacash-wallet-desktop-v2.3.4-x64";
  const run = (...args) => spawnSync(process.execPath, ["scripts/release-artifacts.mjs", ...args], {
    cwd: root, encoding: "utf8", windowsHide: true,
  });
  const result = run("stage-desktop", "windows", "dist");
  assert.equal(result.status, 0, result.stderr);
  file(prefix + ".deb", "!<arch>\n");
  file(prefix + ".AppImage", elf);
  file(prefix + "-portable", elf);
  return { root, prefix, file, verify: () => run("verify-desktop", "dist") };
}

test("both NSIS editions and legacy artifacts receive their own final-byte checksum", (t) => {
  const {root, prefix, verify, file} = fixture(t);
  const read = (suffix) => readFileSync(join(root, prefix + suffix));
  assert.equal(read("-setup.exe").subarray(512).toString(), "light");
  assert.equal(read("-full-setup.exe").subarray(512).toString(), "full");
  // Signing changes the bytes between staging and verification.
  file(prefix + "-full-setup.exe", Buffer.concat([read("-full-setup.exe"), Buffer.from("signed")]));
  const names = readdirSync(join(root, "dist")).sort();
  assert.equal(names.length, 7);
  const result = verify();
  assert.equal(result.status, 0, result.stderr);
  const manifest = readFileSync(join(root, "dist/SHA256SUMS-v2.3.4-desktop.txt"), "ascii");
  assert.equal(manifest, names.map(name => createHash("sha256").update(readFileSync(join(root, "dist", name))).digest("hex") + "  " + name + "\n").join(""));
});

test("rejects duplicated editions and unexpected release assets", (t) => {
  const {root, prefix, verify, file} = fixture(t);
  file(prefix + "-full-setup.exe", readFileSync(join(root, prefix + "-setup.exe")));
  assert.match(verify().stderr, /identical/);
  file("dist/unexpected.exe", "extra");
  assert.match(verify().stderr, /unexpected artifact set/);
});
