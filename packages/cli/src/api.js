// Talking to the Super SSO service: the device flow, refresh, and the platform API.
import { readCredentials, writeCredentials } from "./files.js";

export const CLIENT_ID = "super-sso-cli";
export const DEFAULT_URL = "https://sso.supersolution.io";
const RESOURCE = "urn:super-sso:platform";
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

export class CliError extends Error {
  constructor(code, message, docs) {
    super(message);
    this.code = code;
    this.docs = docs;
  }
}

export function serviceUrl(flag) {
  const url = flag || process.env.SUPER_SSO_URL || readCredentials().current || DEFAULT_URL;
  const parsed = new URL(url);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !local) {
    throw new CliError("insecure_url", "Use an https:// address (http is only for localhost).");
  }
  return url.replace(/\/+$/, "");
}

async function request(url, options) {
  let response;
  try {
    response = await fetch(url, { ...options, redirect: "error" });
  } catch (error) {
    throw new CliError("unreachable", `Could not reach ${new URL(url).origin}: ${error.message}`);
  }
  const text = await response.text();
  let body;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    body = { raw: text };
  }
  return { status: response.status, ok: response.ok, body };
}

function form(url, fields) {
  return request(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
}

// The service answers OAuth endpoints with `error` as a string, and may answer
// others with `{"error":{"code","message","hint"}}`. Older ones send `next_step`.
export function failure(url, { status, body }) {
  const error = typeof body.error === "object" && body.error ? body.error : {};
  const code = error.code ?? (typeof body.error === "string" ? body.error : `http_${status}`);
  const docs = body.error_uri ? new URL(body.error_uri, `${url}/`).href : error.docs_url;
  const message = error.message ?? body.error_description ?? body.message ?? `Request failed (${code}).`;
  const hint = error.hint ?? body.hint ?? body.next_step;
  return new CliError(code, hint ? `${message} ${hint}` : message, docs);
}

function remember(url, tokens, pending) {
  const all = readCredentials();
  all.current = url;
  all.services ??= {};
  all.services[url] = pending
    ? { pending }
    : {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_at: Math.floor(Date.now() / 1000) + Number(tokens.expires_in ?? 0),
      };
  writeCredentials(all);
}

export async function startLogin(url, { readOnly }) {
  const started = await form(`${url}/device_authorization`, {
    client_id: CLIENT_ID,
    resource: RESOURCE,
    scope: readOnly ? "platform:read" : "platform:read platform:write",
  });
  if (!started.ok) throw failure(url, started);
  const pending = {
    ...started.body,
    deadline: Math.floor(Date.now() / 1000) + Number(started.body.expires_in ?? 600),
  };
  remember(url, null, pending);
  return pending;
}

export async function finishLogin(url) {
  const pending = readCredentials().services?.[url]?.pending;
  if (!pending) throw new CliError("no_pending_login", "Run `super-sso login` first.");
  let interval = Number(pending.interval ?? 5);
  while (Math.floor(Date.now() / 1000) < pending.deadline) {
    await new Promise((done) => setTimeout(done, interval * 1000));
    const answer = await form(`${url}/token`, {
      grant_type: DEVICE_GRANT,
      client_id: CLIENT_ID,
      device_code: pending.device_code,
    });
    if (answer.ok) {
      remember(url, answer.body);
      return;
    }
    if (answer.body.error === "slow_down") interval += 5;
    else if (answer.body.error !== "authorization_pending") throw failure(url, answer);
  }
  throw new CliError("expired_token", "The code expired. Run `super-sso login` again.");
}

async function accessToken(url) {
  const stored = readCredentials().services?.[url];
  if (!stored?.access_token) {
    throw new CliError("not_logged_in", `Not signed in to ${url}. Run \`super-sso login\`.`);
  }
  if (stored.expires_at - 30 > Math.floor(Date.now() / 1000)) return stored.access_token;
  const answer = await form(`${url}/token`, {
    grant_type: "refresh_token",
    client_id: CLIENT_ID,
    refresh_token: stored.refresh_token ?? "",
  });
  if (!answer.ok) {
    throw new CliError("session_ended", "Access ended or was revoked. Run `super-sso login` again.");
  }
  remember(url, answer.body);
  return answer.body.access_token;
}

export async function logout(url) {
  const all = readCredentials();
  const stored = all.services?.[url];
  if (stored?.refresh_token) {
    await form(`${url}/revoke`, { client_id: CLIENT_ID, token: stored.refresh_token });
  }
  delete all.services?.[url];
  writeCredentials(all);
}

export function platform(url) {
  return async function call(method, path, body) {
    const answer = await request(`${url}/platform/v1${path}`, {
      method,
      headers: {
        authorization: `Bearer ${await accessToken(url)}`,
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!answer.ok) throw failure(url, answer);
    return answer.body;
  };
}
