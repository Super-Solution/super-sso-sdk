# Releasing

Only the owner publishes. All 13 packages carry one version.

## Before any release

```sh
pnpm install --frozen-lockfile
pnpm verify          # layering, build, types, tests, Go
pnpm build:examples
pnpm test:pack       # packs every package and installs it into an empty project
```

## The first release (nothing is on npm yet)

npm Trusted Publishing can only be set up on a package that exists, so the first version is published from a
machine signed in to npm with rights on the `@supersolutions` scope.

1. On `main`, clean: `npm login`, then `pnpm pack:local` (tarballs land in `.packs/`).
2. Publish in dependency order:

   ```sh
   for p in core client web react vue svelte solid react-native server express hono mcp cli; do
     npm publish ".packs/supersolutions-super-sso-$p-0.1.0.tgz" --access public
   done
   ```

3. For each of the 13 packages, on npmjs.com: package settings, Trusted Publisher, GitHub Actions, organization
   `Super-Solution`, repository `super-sso-sdk`, workflow `npm-publish.yml`.
4. Remove the "not on npm yet" lines from `README.md`, `docs/README.zh-TW.md` and `llms.txt`.

A published version cannot be replaced. If the loop stops part way, fix the cause and run it again from the
package that failed.

## Later releases

1. Set the new version in every `packages/**/package.json`, and merge to `main`.
2. Run the **Publish npm packages** workflow on `main` with that exact version.
