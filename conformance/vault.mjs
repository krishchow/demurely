import * as d from "../packages/typescript/dist/index.js";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const names = ["VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID"];
const cases = JSON.parse(readFileSync(new URL("vault.json", import.meta.url)));

test("vault cases", { skip: !!process.env.TEST_VAULT }, async (t) => {
  let replies, seen;
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const part of req) body += part;
    seen.push([req.headers["x-vault-token"], body]);
    const [status, data] = replies[`${req.method} ${req.url}`] ?? [500, {}];
    if (status === 0) return void setTimeout(() => res.destroy(), 1000);
    res.writeHead(status, status === 307 ? { Location: "/elsewhere" } : {});
    res.end(data === null ? "oops" : JSON.stringify(data));
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const dir = mkdtempSync(join(tmpdir(), "demurely-"));
  t.after(() => {
    server.closeAllConnections();
    server.close();
    rmSync(dir, { recursive: true });
  });
  writeFileSync(join(dir, "secret-id"), "s3cret\n");
  for (const c of cases) {
    await t.test(c.name, async () => {
      replies = c.replies;
      seen = [];
      for (const name of names) delete process.env[name];
      Object.assign(process.env, {
        VAULT_ADDR: `http://127.0.0.1:${server.address().port}/`,
        CREDENTIALS_DIRECTORY: dir,
        ...c.env,
      });
      const result = d.resolve(c.ref ?? "vault://secret/app#token", {
        allowedSchemes: ["vault", "systemd"],
        timeout: c.timeout ?? 5,
      });
      if (c.error) await assert.rejects(result, d[c.error]);
      else {
        assert.equal(await result, c.value);
        assert.equal(seen.at(-1)[0], c.sent);
      }
      if (c.login) assert.deepEqual(JSON.parse(seen[0][1]), c.login);
    });
  }
});

test("vault server", { skip: !process.env.TEST_VAULT }, async () => {
  assert.equal(
    await d.resolve(process.env.TEST_VAULT, { allowedSchemes: ["vault"] }),
    "demo",
  );
});
