import * as d from "../packages/typescript/dist/index.js";
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
test("shared vectors", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "demurely-"));
  t.after(() => rmSync(dir, { recursive: true }));
  Object.assign(process.env, {
    CREDENTIALS_DIRECTORY: dir,
    DM_SAMPLE: "snow 雪",
    DM_EMPTY: "",
  });
  delete process.env.DM_UNSET;
  const path = join(dir, "vars");
  writeFileSync(join(dir, "token"), "line\n");
  writeFileSync(join(dir, "bytes"), Buffer.from([255]));
  for (const c of JSON.parse(
    readFileSync(new URL("cases.json", import.meta.url)),
  )) {
    writeFileSync(path, c.input);
    const result = d.dotenvValues(path, { override: true });
    if (c.error) await assert.rejects(result, d[c.error]);
    else assert.deepEqual({ ...(await result) }, c.values);
  }
  assert.equal((await d.resolveBytes("systemd://bytes"))[0], 255);
  const ref = "file://" + dir + "/token";
  assert.equal(await d.resolve(ref, { fileRoots: [dir] }), "line\n");
  await assert.rejects(d.resolve(ref), d.PermissionDenied);
  writeFileSync(path, "DM_NEW=ok\nDM_SAMPLE=env://DM_UNSET");
  assert.equal(
    await (await d.dotenv(path, { override: true })).get("DM_NEW"),
    "ok",
  );
  assert.equal((await d.dotenvValues(path)).DM_SAMPLE, "snow 雪");
  await assert.rejects(
    d.loadDotenv(path, { override: true }),
    d.SecretNotFound,
  );
  assert.equal(process.env.DM_NEW, undefined);
  await assert.rejects(
    d.resolve("env://A", {
      providers: {
        env: () => {
          throw Error("SENSITIVE");
        },
      },
    }),
    d.ProviderUnavailable,
  );
  if (process.env.TEST_VALS)
    assert.equal(
      await d.resolve("ref+echo://demo", {
        allowedSchemes: ["ref+"],
        valsBackends: ["echo"],
      }),
      "demo",
    );
});

test("external providers require opt-in and machine auth", async () => {
  delete process.env.OP_SERVICE_ACCOUNT_TOKEN;
  await assert.rejects(
    d.resolve("op://a/b/c", { allowedSchemes: ["op"], valsBackends: ["op"] }),
    d.AuthenticationRequired,
  );
  await assert.rejects(
    d.resolve("ref+vault://test", {
      allowedSchemes: ["ref+"],
      valsBackends: ["echo"],
    }),
    d.PermissionDenied,
  );
});
