// Svelte libraries ship their source and the app compiles it, so building is checking that the components compile.
import { readdirSync, readFileSync } from "node:fs";
import { compile } from "svelte/compiler";

const source = new URL("./src/", import.meta.url);
for (const file of readdirSync(source).filter((name) => name.endsWith(".svelte"))) {
  const { warnings } = compile(readFileSync(new URL(file, source), "utf8"), { filename: file });
  if (warnings.length) throw new Error(`${file}: ${warnings.map((w) => w.message).join("; ")}`);
}
console.log("svelte: compiled");
