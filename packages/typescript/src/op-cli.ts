import { execFile } from "node:child_process";
import * as E from "./generated.js";

/** Read one 1Password field with the signed-in op command. */
export function readOpCli(
  target: string,
  timeout: number = E.spec.op_cli.timeout * 1000,
  account?: string,
): Promise<Uint8Array> {
  const ref = "op://" + target;
  return new Promise((ok, fail) => {
    const child = execFile(
      "op",
      ["read", "--no-newline", "--cache=false"].concat([
        "--format",
        "human-readable",
        ref,
      ]),
      {
        encoding: "buffer",
        timeout,
        killSignal: "SIGKILL",
        env: account ? { ...process.env, OP_ACCOUNT: account } : process.env,
      },
      (err, data, stderr) => {
        if (!err) return ok(data);
        if (err.code === "ENOENT") return fail(new E.DependencyMissing());
        if (err.killed) return fail(new E.ResolutionTimeout());
        const message = stderr.toString().replaceAll(ref, "").toLowerCase();
        const known = E.spec.op_cli.errors.find(([pattern]) =>
          new RegExp(pattern).test(message),
        );
        fail(new E[known ? known[1] : "ProviderUnavailable"]());
      },
    );
    child.stdin?.end();
  });
}
