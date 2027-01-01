// What a user gets: pack every package, install the tarballs into an empty
// project, import them and run the CLI. Needs the npm registry for the
// framework peers. Run `pnpm build` first.
//
//   pnpm test:pack
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const packs = join(root, ".packs");
execFileSync("node", [join(root, "scripts/pack.mjs")], { stdio: ["ignore", "ignore", "inherit"] });

const app = mkdtempSync(join(tmpdir(), "super-sso-pack-"));
const run = (command, args) => execFileSync(command, args, { cwd: app, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
try {
  // React Native is left out: its peers are a whole mobile toolchain.
  const tarballs = readdirSync(packs).filter((file) => !file.includes("react-native"));
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "app", private: true, type: "module" }));
  run("npm", ["install", "--no-audit", "--no-fund", ...tarballs.map((file) => join(packs, file))]);

  const scope = join(app, "node_modules/@supersolutions");
  const installed = readdirSync(scope);
  assert.equal(installed.length, tarballs.length, installed.join(" "));
  const targets = (entry) => (typeof entry === "string" ? [entry] : Object.values(entry).flatMap(targets));
  for (const name of installed) {
    const manifest = JSON.parse(readFileSync(join(scope, name, "package.json"), "utf8"));
    for (const file of [...targets(manifest.exports ?? {}), ...Object.values(manifest.bin ?? {})])
      assert.ok(existsSync(join(scope, name, file)), `${manifest.name} points at a missing file: ${file}`);
    assert.ok(!JSON.stringify(manifest.dependencies ?? {}).includes("workspace:"), `${manifest.name} keeps workspace:`);
    for (const file of ["README.md", "LICENSE"]) assert.ok(existsSync(join(scope, name, file)), `${manifest.name}: no ${file}`);
  }

  // Svelte, Vue and Solid bindings are compiled by the app's bundler, so only
  // the packages plain Node can load are imported.
  const loadable = ["core", "client", "web", "react", "server", "express", "hono", "mcp"].map((n) => `@supersolutions/super-sso-${n}`);
  writeFileSync(
    join(app, "load.mjs"),
    `for (const name of ${JSON.stringify(loadable)}) if (!Object.keys(await import(name)).length) throw new Error(name + " exports nothing");`,
  );
  run("node", ["load.mjs"]);
  assert.match(run(join(app, "node_modules/.bin/super-sso"), ["--help"]), /super-sso/);

  // The declarations hold up under strict, with the oldest @types/react the peer range
  // allows and without skipLibCheck, for both ways TypeScript resolves a package.
  run("npm", ["install", "--no-audit", "--no-fund", "typescript@5.9", "@types/react@18", "@types/node@22"]);
  writeFileSync(join(app, "types.ts"), loadable.map((name, i) => `import * as m${i} from "${name}";\nexport const k${i} = Object.keys(m${i});`).join("\n"));
  for (const [moduleResolution, module] of [["bundler", "esnext"], ["node16", "node16"]]) {
    writeFileSync(
      join(app, "tsconfig.json"),
      JSON.stringify({ compilerOptions: { strict: true, noEmit: true, target: "es2022", module, moduleResolution, lib: ["es2023", "dom", "dom.iterable"], types: ["node"] }, files: ["types.ts"] }),
    );
    try {
      run(join(app, "node_modules/.bin/tsc"), ["-p", "tsconfig.json"]);
    } catch (error) {
      assert.fail(`types do not check under moduleResolution ${moduleResolution}:\n${error.stdout}`);
    }
  }
  console.log(`ok: ${installed.length} packages install and load`);
} finally {
  rmSync(app, { recursive: true, force: true });
}
