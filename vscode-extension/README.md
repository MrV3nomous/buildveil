# Buildveil Context Explorer for VS Code

This extension provides two commands:

- **Buildveil: Scan Build Context** runs the configured Buildveil executable and reports the result.
- **Buildveil: Open Context Explorer** opens an interactive webview with context metrics, security findings, Dockerfile source checks and searchable included/excluded paths.

## Requirements

- Visual Studio Code 1.85 or newer.
- Buildveil 0.2.3 or newer installed and available on `PATH`, or configured with `buildveil.executable`.

## Settings

| Setting | Default | Purpose |
|---|---|---|
| `buildveil.executable` | `buildveil` | Executable name or absolute path |
| `buildveil.context` | `${workspaceFolder}` | Build context directory |
| `buildveil.dockerfile` | `Dockerfile` | Dockerfile relative to the context |
| `buildveil.maxFileSize` | `4194304` | Maximum content-inspection size per file |

## Package and install

The source archive does not include a prebuilt VSIX. Install the standard packaging tool and package the extension from this directory:

```sh
npm install --global @vscode/vsce
vsce package
```

Then install the generated VSIX (the filename includes the package version):

```sh
code --install-extension ./buildveil-context-explorer-0.2.3.vsix
```

To develop the extension, open this directory as a VS Code extension development host using **Run Extension** from the VS Code debugger.

The extension invokes the local Buildveil executable with JSON output. It does not upload source files or matched secret values.

## Preview unsaved ignore-file edits

Open a `.dockerignore` or Dockerfile-specific ignore file in the editor and run **Buildveil: Preview .dockerignore Changes** from the Command Palette. Buildveil compares the unsaved contents with the current context, showing newly included/excluded paths, new findings and newly broken `COPY`/`ADD` sources. The extension writes only a short-lived private temporary file outside the project and removes it after the comparison; the open editor and project file are not modified.
