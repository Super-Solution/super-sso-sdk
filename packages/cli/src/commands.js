// What each command does. Every one returns a plain object (for `--json`) and
// a sentence or two for a person. Nothing here prompts, and no secret is ever
// part of either.
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";

import { CliError, finishLogin, logout, platform, serviceUrl, startLogin } from "./api.js";
import { readEnvFile, writeEnvFile } from "./files.js";

const DEFAULT_REDIRECT = "http://localhost:3000/api/auth/callback";

const envFile = (flags) => flags["write-env"] || flags["env-file"] || ".env.local";

export function parsePermission(text) {
  const match = /^(.+?):(low|medium|high):(.+)$/.exec(text);
  if (match) return { key: match[1], risk: match[2], name: match[3] };
  return { key: text, risk: "medium", name: text };
}

async function findProject(call, flags) {
  const { projects } = await call("GET", "/projects");
  const wanted = flags.project || readEnvFile(envFile(flags)).SUPER_SSO_PROJECT_ID;
  if (wanted) {
    const found = projects.filter((p) => p.id === wanted || p.name === wanted);
    if (found.length === 1) return found[0];
    if (flags.project) throw new CliError("unknown_project", `No single project "${wanted}".`);
  }
  if (projects.length === 1) return projects[0];
  if (projects.length === 0) {
    throw new CliError("no_project", "You have no project yet. Run `super-sso projects create <name>`.");
  }
  const names = projects.map((p) => `${p.name} (${p.id})`).join(", ");
  throw new CliError("ambiguous_project", `Choose one with --project: ${names}`);
}

// The one named by --env, else the only one, else `default`.
function environmentOf(project, flags) {
  const all = project.environments;
  const found = flags.env
    ? all.find((e) => e.name === flags.env || e.id === flags.env)
    : all.length === 1
      ? all[0]
      : all.find((e) => e.name === "default");
  if (!found) {
    const names = all.map((e) => e.name).join(", ");
    throw new CliError("unknown_environment", `Choose one with --env: ${names}.`);
  }
  return found;
}

async function context(flags) {
  const url = serviceUrl(flags.url);
  const call = platform(url);
  const project = await findProject(call, flags);
  const environment = environmentOf(project, flags);
  return { url, call, project, environment, base: `/environments/${environment.id}` };
}

function appName() {
  try {
    const name = JSON.parse(readFileSync("package.json", "utf8")).name;
    if (name) return name.replace(/^@[^/]+\//, "");
  } catch {
    // no package.json: fall through to the directory name
  }
  return basename(resolve("."));
}

async function init(flags) {
  const url = serviceUrl(flags.url);
  const call = platform(url);
  const file = envFile(flags);
  const current = readEnvFile(file);
  const name = String(flags.name || appName()).slice(0, 60);

  let { projects } = await call("GET", "/projects");
  let project;
  let createdProject = false;
  if (projects.length === 0 && !flags.project) {
    project = await call("POST", "/projects", { name });
    createdProject = true;
  } else {
    project = await findProject(call, flags);
  }
  const environment = environmentOf(project, flags);
  const base = `/environments/${environment.id}`;
  const redirect = flags.redirect?.[0] || DEFAULT_REDIRECT;
  const origin = new URL(redirect).origin;

  const { apps } = await call("GET", `${base}/apps`);
  let app = apps.find((a) => a.client_id === current.SUPER_SSO_CLIENT_ID);
  const values = {};
  if (app) {
    if (!app.redirect_uris.includes(redirect)) {
      await call("PATCH", `${base}/apps/${app.client_id}`, {
        redirect_uris: [...app.redirect_uris, redirect],
      });
    }
  } else {
    app = await call("POST", `${base}/apps`, {
      name,
      confidential: !flags.public,
      redirect_uris: flags.redirect?.length ? flags.redirect : [redirect],
      post_logout_redirect_uris: [`${origin}/`],
    });
    if (app.client_secret) values.SUPER_SSO_CLIENT_SECRET = app.client_secret;
  }
  Object.assign(values, {
    SUPER_SSO_PROJECT_ID: project.id,
    SUPER_SSO_ISSUER: environment.issuer,
    SUPER_SSO_CLIENT_ID: app.client_id,
    APP_URL: origin,
  });
  if (!current.SUPER_SSO_COOKIE_SECRET) {
    values.SUPER_SSO_COOKIE_SECRET = randomBytes(32).toString("base64url");
  }
  writeEnvFile(file, values);

  const missingSecret = app.confidential && !values.SUPER_SSO_CLIENT_SECRET && !current.SUPER_SSO_CLIENT_SECRET;
  return {
    data: {
      project: { id: project.id, name: project.name, created: createdProject },
      environment: { id: environment.id, name: environment.name, issuer: environment.issuer },
      app: { client_id: app.client_id, name: app.name },
      env_file: file,
      wrote: Object.keys(values),
    },
    text: [
      `${createdProject ? "Created" : "Using"} project "${project.name}" (environment ${environment.name}).`,
      `Wrote ${Object.keys(values).join(", ")} to ${file}.`,
      missingSecret
        ? `${file} has no client secret: run \`super-sso apps rotate-secret ${app.client_id}\`.`
        : `Next: follow ${url}/docs/nextjs.md (or /docs/overview.md for other stacks).`,
    ].join("\n"),
  };
}

export const commands = {
  async login(flags) {
    const url = serviceUrl(flags.url);
    if (!flags.finish) {
      const pending = await startLogin(url, { readOnly: flags["read-only"] });
      const link = pending.verification_uri_complete || pending.verification_uri;
      process.stderr.write(`Open ${link}\nand check the code is ${pending.user_code}.\n`);
      // For an agent whose tool returns only when the command exits.
      if (flags.start) {
        return {
          data: { verification_uri: link, user_code: pending.user_code },
          text: "Then run `super-sso login --finish`.",
        };
      }
    }
    await finishLogin(url);
    return { data: { signed_in: true, url }, text: `Signed in to ${url}.` };
  },

  async logout(flags) {
    const url = serviceUrl(flags.url);
    await logout(url);
    return { data: { signed_out: true, url }, text: `Signed out of ${url}.` };
  },

  async whoami(flags) {
    const data = await platform(serviceUrl(flags.url))("GET", "/me");
    return { data, text: `${data.user.email} at ${data.issuer}` };
  },

  init,

  async "projects list"(flags) {
    const data = await platform(serviceUrl(flags.url))("GET", "/projects");
    return {
      data,
      text: data.projects.map((p) => `${p.id}  ${p.name}`).join("\n") || "No projects yet.",
    };
  },

  async "projects create"(flags, [name]) {
    if (!name) throw new CliError("usage", "super-sso projects create <name>");
    const data = await platform(serviceUrl(flags.url))("POST", "/projects", { name });
    return { data, text: `Created ${data.name} (${data.id}).` };
  },

  async "apps list"(flags) {
    const { call, base } = await context(flags);
    const data = await call("GET", `${base}/apps`);
    return {
      data,
      text: data.apps.map((a) => `${a.client_id}  ${a.name}`).join("\n") || "No apps yet.",
    };
  },

  async "apps rotate-secret"(flags, [client]) {
    if (!client) throw new CliError("usage", "super-sso apps rotate-secret <client_id>");
    const { call, base } = await context(flags);
    const answer = await call("POST", `${base}/apps/${encodeURIComponent(client)}/secret`);
    const file = envFile(flags);
    writeEnvFile(file, { SUPER_SSO_CLIENT_SECRET: answer.client_secret });
    return {
      data: { client_id: client, env_file: file },
      text: `New secret written to ${file}. The old one no longer works.`,
    };
  },

  async "users list"(flags) {
    const { call, base } = await context(flags);
    const data = await call("GET", `${base}/users`);
    return {
      data,
      text: data.users.map((u) => `${u.id}  ${u.status}  ${u.email}`).join("\n") || "No users yet.",
    };
  },

  async "users create"(flags, [email]) {
    if (!email) throw new CliError("usage", "super-sso users create <email>");
    const { call, base } = await context(flags);
    const user = await call("POST", `${base}/users`, { email });
    const file = envFile(flags);
    writeEnvFile(file, {
      SUPER_SSO_TEST_USER_EMAIL: user.email,
      SUPER_SSO_TEST_USER_PASSWORD: user.password,
    });
    return {
      data: { id: user.id, email: user.email, env_file: file },
      text: `Test user ${user.email} created. Its password is in ${file}.`,
    };
  },

  async "resources list"(flags) {
    const { call, base } = await context(flags);
    const data = await call("GET", `${base}/resources`);
    return {
      data,
      text: data.resources.map((r) => `${r.id}  ${r.audience}`).join("\n") || "No APIs yet.",
    };
  },

  async "resources create"(flags) {
    if (!flags.name || !flags.audience || !flags.permission?.length) {
      throw new CliError(
        "usage",
        'super-sso resources create --name N --audience URL --permission "key:low:Name"',
      );
    }
    const { call, base } = await context(flags);
    const data = await call("POST", `${base}/resources`, {
      name: flags.name,
      audience: flags.audience,
      permissions: flags.permission.map(parsePermission),
    });
    return { data, text: `Registered ${flags.audience}.` };
  },

  async "webhooks list"(flags) {
    const { call, base } = await context(flags);
    const data = await call("GET", `${base}/webhooks`);
    return {
      data,
      text: data.webhooks.map((w) => `${w.id}  ${w.url}`).join("\n") || "No webhooks yet.",
    };
  },

  async "webhooks create"(flags, [target]) {
    if (!target) throw new CliError("usage", "super-sso webhooks create <url> [--event name]");
    const { call, base } = await context(flags);
    const hook = await call("POST", `${base}/webhooks`, { url: target, events: flags.event ?? [] });
    const file = envFile(flags);
    writeEnvFile(file, { SUPER_SSO_WEBHOOK_SECRET: hook.secret });
    return {
      data: { id: hook.id, url: hook.url, events: hook.events, env_file: file },
      text: `Webhook added. Its signing secret is in ${file}.`,
    };
  },

  async "domain set"(flags, [domain]) {
    if (!domain) throw new CliError("usage", "super-sso domain set <domain>");
    const { call, base, environment } = await context(flags);
    const data = await call("PUT", `${base}/domain`, { domain });
    const record = data.custom_domain?.dns_record;
    return {
      data,
      text: record
        ? `For ${environment.name}, add this DNS record, then run \`super-sso domain verify\`:\n` +
          `  ${record.type}  ${record.name}  ${record.value}`
        : `${domain} is already verified.`,
    };
  },

  async "domain verify"(flags) {
    const { call, base } = await context(flags);
    const data = await call("POST", `${base}/domain/verify`, {});
    return { data, text: `Verified. The issuer is now ${data.issuer}.` };
  },

  async audit(flags) {
    const { call, base } = await context(flags);
    const query = flags.since ? `?since=${encodeURIComponent(flags.since)}` : "";
    const data = await call("GET", `${base}/audit${query}`);
    return {
      data,
      text: data.entries
        .map((e) => `${e.at}  ${e.event}  ${e.user_email ?? ""}`)
        .join("\n"),
    };
  },
};
