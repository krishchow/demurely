import * as E from "./generated.js";
import { spec } from "./generated.js";

type Failure = new () => E.ResolutionError;

// Read one field of a KV v2 secret from Vault or OpenBao.
export async function readVault(
  target: string,
  resolve: (ref: string) => Promise<string>,
  timeout: number,
): Promise<Uint8Array> {
  const signal = AbortSignal.timeout(timeout);
  const setting = async (name: string) => {
    let value = process.env[name] ?? "";
    const scheme = new RegExp(spec.scheme).exec(value)?.[1];
    if (scheme) {
      if (!["env", "file", "systemd"].includes(scheme))
        throw new E.AuthenticationRequired();
      value = await resolve(value);
    }
    value = value.replace(/[\r\n]+$/, "");
    if (!/^[\x21-\x7e]*$/.test(value)) throw new E.AuthenticationRequired();
    return value;
  };
  const call = async (
    path: string,
    init: RequestInit,
    refused: Record<number, Failure>,
  ) => {
    try {
      const reply = await fetch(address + path, {
        ...init,
        redirect: "manual",
        signal,
      });
      if (reply.status === 200) return (await reply.json()) as any;
      await reply.body?.cancel();
      if (reply.status === 501 || reply.status === 503)
        throw new E.StoreLocked();
      throw new (refused[reply.status] ?? E.ProviderUnavailable)();
    } catch (err) {
      if (signal.aborted) throw new E.ResolutionTimeout();
      throw err;
    }
  };

  const address = (process.env.VAULT_ADDR ?? "").replace(/\/$/, "");
  if (!/^https?:\/\/[A-Za-z0-9.:[\]-]+$/.test(address))
    throw new E.ProviderUnavailable();
  let token = await setting("VAULT_TOKEN");
  if (!token) {
    const role_id = await setting("VAULT_ROLE_ID");
    const secret_id = await setting("VAULT_SECRET_ID");
    if (!role_id || !secret_id) throw new E.AuthenticationRequired();
    const reply = await call(
      "/v1/auth/approle/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Request": "true",
        },
        body: JSON.stringify({ role_id, secret_id }),
      },
      { 400: E.AuthenticationRequired, 403: E.AuthenticationRequired },
    );
    token = reply.auth.client_token;
  }
  const [path, field] = target.split("#");
  const slash = path.indexOf("/");
  const reply = await call(
    `/v1/${path.slice(0, slash)}/data${path.slice(slash)}`,
    { headers: { "X-Vault-Token": token, "X-Vault-Request": "true" } },
    { 403: E.PermissionDenied, 404: E.SecretNotFound },
  );
  const data = reply.data.data ?? {};
  if (!Object.hasOwn(data, field)) throw new E.SecretNotFound();
  if (typeof data[field] !== "string") throw new E.InvalidEncoding();
  return Buffer.from(data[field]);
}
