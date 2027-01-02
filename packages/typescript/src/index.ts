import { readFile, realpath, lstat, stat } from "node:fs/promises";
import { execFile } from "node:child_process";
import { isAbsolute, relative, join, sep } from "node:path";
import { readOpCli } from "./op-cli.js";
import { readVault } from "./vault.js";
import * as E from "./generated.js";
import { spec } from "./generated.js";
export * from "./generated.js";

export type Provider = (target: string) => Promise<Uint8Array> | Uint8Array;
export interface Options {
  allowedSchemes?: Iterable<string>;
  valsBackends?: Iterable<string>;
  fileRoots?: string[];
  timeout?: number;
  strict?: boolean;
  providers?: Record<string, Provider>;
  override?: boolean;
}
const scheme = new RegExp(spec.scheme);
const assignment = new RegExp(spec.assignment);
function text(value: Uint8Array) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      value,
    );
  } catch {
    throw new E.InvalidEncoding();
  }
}
function normalize(error: unknown): E.ResolutionError {
  if (error instanceof E.ResolutionError) return error;
  switch ((error as NodeJS.ErrnoException)?.code) {
    case "ENOENT":
      return new E.SecretNotFound();
    case "ERR_MODULE_NOT_FOUND":
    case "MODULE_NOT_FOUND":
      return new E.DependencyMissing();
    case "EACCES":
    case "EPERM":
      return new E.PermissionDenied();
    case "AbortError":
    case "ABORT_ERR":
    case "ETIMEDOUT":
      return new E.ResolutionTimeout();
    case "Locked":
      return new E.StoreLocked();
    default:
      return new E.ProviderUnavailable();
  }
}
async function read(path: string, roots: string[]) {
  if (
    !isAbsolute(path) ||
    path.split(sep).includes("..") ||
    /^[\\/]{2}/.test(path)
  )
    throw new E.InvalidReference();
  const actual = await realpath(path);
  for (const root of roots) {
    const rel = relative(await realpath(root), actual);
    if (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel)) {
      if (!(await stat(actual)).isFile()) throw new E.InvalidReference();
      return readFile(actual);
    }
  }
  throw new E.PermissionDenied();
}
function vals(ref: string, timeout: number): Promise<Uint8Array> {
  return new Promise((ok, fail) => {
    const child = execFile(
      "vals",
      ["get", "-s", ref],
      { encoding: "buffer", timeout, killSignal: "SIGKILL" },
      (err, data) => {
        if (!err) ok(data);
        else
          fail(
            err.code === "ENOENT"
              ? new E.DependencyMissing()
              : err.killed
                ? new E.ResolutionTimeout()
                : new E.ProviderUnavailable(),
          );
      },
    );
    child.stdin?.end();
  });
}
export class Resolver {
  private allowed: Set<string>;
  private backends: Set<string>;
  constructor(
    private options: Options = {},
    private opAccount?: string,
  ) {
    this.allowed = new Set(options.allowedSchemes ?? spec.defaults);
    this.backends = new Set(options.valsBackends);
  }
  async resolve(ref: string) {
    return text(await this.resolveBytes(ref));
  }
  async resolveBytes(ref: string): Promise<Uint8Array> {
    const m = scheme.exec(ref);
    if (!m || /[\0\r\n]/.test(ref)) throw new E.InvalidReference();
    const key = m[1].startsWith("ref+") ? "ref+" : m[1],
      target = ref.slice(m[0].length);
    const custom = this.options.providers;
    const provider =
      custom && Object.hasOwn(custom, key) ? custom[key] : undefined;
    const pattern = Object.hasOwn(spec.patterns, key)
      ? spec.patterns[key as E.Scheme]
      : undefined;
    if (!pattern && !provider) throw new E.UnsupportedProvider();
    if (!target || (pattern && !new RegExp("^" + pattern + "$").test(target)))
      throw new E.InvalidReference();
    if (!this.allowed.has(key)) throw new E.PermissionDenied();
    const timeout = (this.options.timeout ?? spec.timeout) * 1000;
    try {
      if (provider) return await provider(target);
      if (key === "env") {
        const value = process.env[target];
        if (value === undefined) throw new E.SecretNotFound();
        return Buffer.from(value);
      }
      if (key === "file")
        return await read(
          process.platform === "win32" ? target.slice(1) : target,
          this.options.fileRoots ?? [],
        );
      if (key === "systemd") {
        const dir = process.env.CREDENTIALS_DIRECTORY;
        if (!dir) throw new E.ProviderUnavailable();
        const path = join(dir, target);
        if ((await lstat(path)).isSymbolicLink())
          throw new E.PermissionDenied();
        return await read(path, [dir]);
      }
      if (key === "vault")
        return await readVault(target, (ref) => this.resolve(ref), timeout);
      if (key === "op-cli")
        return await readOpCli(
          target,
          this.options.timeout === undefined ? undefined : timeout,
          this.opAccount,
        );
      if (key === "keyring") {
        const { AsyncEntry } = await import("@napi-rs/keyring");
        const [service, user] = target.split("/");
        const entry = new AsyncEntry(service, user, {
          linux: { store: "secret-service" },
        });
        const signal = AbortSignal.timeout(timeout);
        const value = await entry.getPassword(signal).catch((err) => {
          if (signal.aborted) throw new E.ResolutionTimeout();
          throw err;
        });
        if (value === null) throw new E.SecretNotFound();
        return Buffer.from(value);
      }
      const backend = key === "op" ? "op" : m[1].slice(4);
      if (!this.backends.has(backend) || target.includes("ref+"))
        throw new E.PermissionDenied();
      if (backend === "op" && !process.env.OP_SERVICE_ACCOUNT_TOKEN)
        throw new E.AuthenticationRequired();
      return await vals(key === "op" ? "ref+" + ref : ref, timeout);
    } catch (err) {
      throw normalize(err);
    }
  }
  async dotenv(path = ".env") {
    let entries: Map<string, string>;
    try {
      entries = parse(text(await readFile(path)));
    } catch (e) {
      throw normalize(e);
    }
    const get = async (key: string) => {
      if (!entries.has(key)) throw new E.SecretNotFound();
      if (!this.options.override && Object.hasOwn(process.env, key))
        return process.env[key]!;
      let value = entries.get(key)!;
      const id = scheme.exec(value)?.[1];
      if (
        id &&
        (this.options.strict ||
          Object.hasOwn(spec.patterns, id) ||
          id.startsWith("ref+") ||
          Object.hasOwn(this.options.providers ?? {}, id))
      ) {
        const account =
          this.options.override || !Object.hasOwn(process.env, "OP_ACCOUNT")
            ? entries.get("OP_ACCOUNT")
            : undefined;
        const resolver = account ? new Resolver(this.options, account) : this;
        value = await resolver.resolve(value);
      }
      if (value.includes("\0")) throw new E.InvalidEncoding();
      return value;
    };
    return {
      get,
      values: async () => {
        const values: Record<string, string> = Object.create(null);
        for (const key of entries.keys()) values[key] = await get(key);
        return values;
      },
    };
  }
  async dotenvValues(path = ".env") {
    return (await this.dotenv(path)).values();
  }
  async loadDotenv(path = ".env") {
    const values = await this.dotenvValues(path);
    for (const [k, v] of Object.entries(values)) process.env[k] = v;
    return values;
  }
}
export function parse(input: string) {
  const entries = new Map<string, string>();
  const lines = input.replaceAll("\r\n", "\n").split("\n");
  for (let n = 0; n < lines.length; n++) {
    const line = lines[n];
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const m = assignment.exec(line);
    if (!m || line.includes("\0")) throw new E.InvalidReference();
    let raw = line.slice(m[0].length),
      value = "";
    const quote = raw[0];
    if (quote === "'" || quote === '"') {
      let i = 1;
      for (;;) {
        if (i === raw.length) {
          if (++n >= lines.length) throw new E.InvalidReference();
          raw = lines[n];
          value += "\n";
          i = 0;
          continue;
        }
        if (raw[i] === quote) break;
        if (raw[i] === "\\" && [quote, "\\"].includes(raw[i + 1])) i++;
        value += raw[i++];
      }
      if (!/^[ \t]*(#.*)?$/.test(raw.slice(i + 1)))
        throw new E.InvalidReference();
    } else value = raw.split(/(?:^|[ \t]+)#/, 1)[0].trim();
    entries.set(m[2], value);
  }
  return entries;
}
export const resolve = (ref: string, options?: Options) =>
  new Resolver(options).resolve(ref);
export const resolveBytes = (ref: string, options?: Options) =>
  new Resolver(options).resolveBytes(ref);
export const dotenv = (path?: string, options?: Options) =>
  new Resolver(options).dotenv(path);
export const dotenvValues = (path?: string, options?: Options) =>
  new Resolver(options).dotenvValues(path);
export const loadDotenv = (path?: string, options?: Options) =>
  new Resolver(options).loadDotenv(path);
