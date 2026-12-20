# Buildveil developer-package publishing

This page separates what is already public from the developer packages that still need registry credentials or publisher setup.

## Current distribution status

| Deliverable | Latest available | Next version | Status |
|---|---:|---:|---|
| Buildveil CLI | 0.2.5 | 0.2.7 | Latest published CLI release. The v0.2.6 tag exists but has no published release; v0.2.7 is being prepared. |
| JavaScript/TypeScript SDK | 0.2.5 | 0.2.7 | The v0.2.5 tarball is attached to GitHub Releases; the npm registry package has not been published. |
| VS Code Context Explorer | 0.2.5 | 0.2.7 | The v0.2.5 VSIX is attached to GitHub Releases; neither the Visual Studio Marketplace nor Open VSX listing is published. |

The v0.2.5 GitHub CLI release is complete. Version 0.2.6 has a protected tag but no published GitHub Release because its release workflow failed. The next coordinated CLI, SDK and VS Code package version is 0.2.7. npm and Visual Studio Marketplace publication are separate distribution channels.

## Build and attach the SDK and VSIX to GitHub Releases

After the v0.2.7 GitHub Release has been published, run **Actions → Ecosystem packages → Run workflow** on `main`:

- Set `version` to `0.2.7`.
- Leave `publish_npm` and `publish_marketplace` unchecked for a packaging-only run.

The workflow runs the SDK tests, extension checks, and the installed-VSIX integration suite; creates the npm tarball and VSIX; checks that both package versions match the requested release; calculates `ecosystem-checksums.txt`; and attaches all three files to the existing GitHub Release. Re-running it replaces those ecosystem assets.

This provides direct GitHub downloads even before the external registries are configured.

## Publish the JavaScript SDK to npm

The npm package name is `@buildveil/sdk`. Before publishing:

1. Sign in to the npm account that owns or has publish access to the `@buildveil` scope.
2. Create an npm access token with package publishing permission.
3. Add it to the repository as the Actions secret `NPM_TOKEN`.
4. Run the **Ecosystem packages** workflow with `version=0.2.7` and `publish_npm=true`.

The workflow executes `npm publish --access public` only when that input is selected. Verify the result with:

```sh
npm view @buildveil/sdk@0.2.7 version
```

A token cannot publish a scoped package unless its account has permission for that scope. If `@buildveil` is not owned by the publishing account, resolve the namespace/ownership first rather than renaming the package silently.

## Publish the VS Code extension

The extension identifier is `mrv3nomous.buildveil-context-explorer`. Before publishing:

1. Register and verify the `mrv3nomous` publisher in the Visual Studio Marketplace publisher portal.
2. Create a Personal Access Token with the Marketplace publishing permission required by `vsce`.
3. Add it to the repository as the Actions secret `VSCE_PAT`.
4. Run the **Ecosystem packages** workflow with `version=0.2.7` and `publish_marketplace=true`.

The workflow publishes only when that input is selected. Verify the listing at:

`https://marketplace.visualstudio.com/items?itemName=mrv3nomous.buildveil-context-explorer`

Open VSX is a separate registry with its own publisher account and access token; this workflow does not publish there.

## Credentials and release safety

- Never commit registry tokens, PATs or generated `.npmrc` files.
- The workflow defaults both external-publish inputs to `false`; attaching GitHub Release assets does not publish to npm or the Marketplace.
- Do not report either external package as published until the registry page and a clean consumer installation have both been verified.
- The VS Code extension requires the Buildveil CLI to be installed separately.