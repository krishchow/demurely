import * as d from "../packages/typescript/dist/index.js";
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));

test("op-cli cases", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "demurely-"));
  const before = process.env.PATH;
  t.after(() => {
    process.env.PATH = before;
    rmSync(dir, { recursive: true });
  });
  const cases = JSON.parse(readFileSync(join(here, "op_cli.json")));
  for (const c of cases) {
    Object.assign(process.env, {
      PATH: c.missing ? dir : here,
      FAKE_OP_ARGS: join(dir, "args"),
      FAKE_OP_STDOUT: c.stdout ?? "",
      FAKE_OP_STDERR: c.stderr ?? "",
      FAKE_OP_SLEEP: c.sleep ?? "",
    });
    const result = d.resolve(c.ref ?? "op-cli://vault/item/field", {
      allowedSchemes: ["op-cli"],
      ...(c.timeout ? { timeout: c.timeout } : {}),
    });
    if (c.error)
      await assert.rejects(
        result,
        (e) => e instanceof d[c.error] && !String(e).includes("SENSITIVE"),
        c.name,
      );
    else assert.equal(await result, c.value, c.name);
    if (!c.missing)
      assert.deepEqual(
        readFileSync(join(dir, "args"), "utf8").trimEnd().split("\n"),
        [
          ...["read", "--no-newline", "--cache=false"],
          ...["--format", "human-readable", c.read ?? "op://vault/item/field"],
        ],
      );
  }
});

test("op-cli account", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "demurely-"));
  const before = { ...process.env };
  t.after(() => {
    process.env = before;
    rmSync(dir, { recursive: true });
  });
  const file = join(dir, ".env");
  const cases = JSON.parse(readFileSync(join(here, "op_account.json")));
  for (const c of cases) {
    writeFileSync(file, c.file);
    Object.assign(process.env, {
      PATH: here,
      FAKE_OP_ARGS: join(dir, "args"),
      FAKE_OP_STDOUT: "account",
      FAKE_OP_STDERR: "",
      FAKE_OP_SLEEP: "",
    });
    delete process.env.OP_ACCOUNT;
    if (c.process) process.env.OP_ACCOUNT = c.process;
    const resolver = new d.Resolver({
      allowedSchemes: ["op-cli"],
      override: c.override,
    });
    const values = await resolver.dotenv(file);
    assert.equal(await values.get("A"), c.account, c.name);
    // The account of one file does not stay with the resolver.
    assert.equal(
      await resolver.resolve("op-cli://a/b/c"),
      c.process ?? "",
      c.name,
    );
  }
});

test("op and op-cli are separate", async () => {
  for (const [ref, scheme] of [
    ["op://a/b/c", "op-cli"],
    ["op-cli://a/b/c", "op"],
  ])
    await assert.rejects(
      d.resolve(ref, { allowedSchemes: [scheme], valsBackends: ["op"] }),
      d.PermissionDenied,
    );
});
