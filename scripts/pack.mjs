// Every publishable package as a tarball in .packs/, with workspace versions
// resolved. Run `pnpm build` first.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const out = join(root, ".packs");
rmSync(out, { recursive: true, force: true });

for (const group of ["packages", "packages/bindings", "packages/integrations"]) {
  for (const name of readdirSync(join(root, group))) {
    const dir = join(root, group, name);
    if (!existsSync(join(dir, "package.json"))) continue;
    execFileSync("pnpm", ["pack", "--pack-destination", out], {
      cwd: dir,
      stdio: ["ignore", "ignore", "inherit"],
      env: { ...process.env, npm_config_ignore_scripts: "true" },
    });
  }
}
console.log(readdirSync(out).join("\n"));
