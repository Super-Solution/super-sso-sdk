// Which package may depend on which, read from every package.json and every
// import. Run with `pnpm check:architecture`.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const NAME = "@supersolutions/super-sso-";

// Directory → the super-sso packages it may use, and the other packages it may
// need at run time.
const rules = {
  "packages/core": { uses: [], needs: [] },
  "packages/client": { uses: ["core"], needs: [] },
  "packages/bindings/web": { uses: ["client"], needs: [] },
  "packages/bindings/react": { uses: ["client"], needs: ["react"] },
  "packages/bindings/vue": { uses: ["client", "web"], needs: ["vue"] },
  "packages/bindings/svelte": { uses: ["client", "web"], needs: ["svelte"] },
  "packages/bindings/solid": { uses: ["client", "web"], needs: ["solid-js", "@solidjs/web"] },
  "packages/bindings/react-native": { uses: ["client", "react"], needs: ["react", "react-native"] },
  "packages/integrations/server": { uses: ["core"], needs: [] },
  "packages/integrations/express": { uses: ["core"], needs: [] },
  "packages/integrations/hono": { uses: ["core"], needs: [] },
  "packages/integrations/mcp": { uses: ["core"], needs: [] },
  "packages/cli": { uses: [], needs: [] },
};

const problems = [];
const files = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });

const found = ["packages", "packages/bindings", "packages/integrations"].flatMap((dir) =>
  readdirSync(join(root, dir))
    .filter((name) => !["bindings", "integrations"].includes(name))
    .map((name) => `${dir}/${name}`),
);
for (const dir of found) if (!rules[dir]) problems.push(`${dir}: not in scripts/check-architecture.mjs`);

for (const [dir, { uses, needs }] of Object.entries(rules)) {
  const manifest = JSON.parse(readFileSync(join(root, dir, "package.json"), "utf8"));
  const short = dir.split("/").pop();
  if (manifest.name !== `${NAME}${short}`) problems.push(`${dir}: should be named ${NAME}${short}`);
  if (manifest.license !== "Apache-2.0") problems.push(`${dir}: licence is not Apache-2.0`);
  for (const file of ["README.md", "LICENSE", "NOTICE"]) {
    if (!readdirSync(join(root, dir)).includes(file)) problems.push(`${dir}: no ${file}`);
  }

  const allowed = new Set([...uses.map((u) => NAME + u), ...needs]);
  for (const field of ["dependencies", "peerDependencies"]) {
    for (const name of Object.keys(manifest[field] ?? {})) {
      if (!allowed.has(name)) problems.push(`${dir}: ${field} may not include ${name}`);
    }
  }

  for (const file of files(join(root, dir, "src"))) {
    if (!/\.(ts|js|svelte)$/.test(file)) continue;
    const source = readFileSync(file, "utf8").replace(/^\s*(\/\/|\*|\/\*).*$/gm, "");
    for (const [, from] of source.matchAll(/(?:\bfrom\s+|\bimport\s*\(?\s*)["']([^"']+)["']/g)) {
      const at = relative(root, file);
      if (from.startsWith(".") || from.startsWith("node:")) {
        if (from.startsWith("node:") && dir !== "packages/cli") problems.push(`${at}: only the CLI may use Node built-ins`);
        continue;
      }
      const name = from.split("/").slice(0, from.startsWith("@") ? 2 : 1).join("/");
      if (!allowed.has(name)) problems.push(`${at}: may not import ${from}`);
    }
  }
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`architecture: ${Object.keys(rules).length} packages in order`);
