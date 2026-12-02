import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";

test("committed DENUE inventory is reproducible and complete", () => {
  const output = execFileSync(process.execPath, ["scripts/denue-inventory.js", "check"], {
    cwd: process.cwd(),
    encoding: "utf8"
  });
  assert.match(output, /7\/7 operations mapped/);
});
