# Buildveil JavaScript SDK

The SDK wraps the Buildveil executable and exposes typed functions for Node.js and TypeScript applications. It has no npm runtime dependencies. Install Buildveil separately and place it on `PATH`, or set `BUILDVEIL_BIN` / `binaryPath` to its absolute path.

Requires Node.js 18 or newer.

## Install

```sh
npm install @buildveil/sdk
```

Install the Buildveil CLI separately from the [GitHub releases](https://github.com/MrV3nomous/buildveil/releases/latest). The SDK invokes that local executable; it does not bundle the CLI.
```sh
npm test
npm run check
```

```js
import { scanContext, explainPath, compareIgnoreFile, scanCompose } from '@buildveil/sdk';

const report = await scanContext('.', { failOn: 'none' });
const secretPath = await explainPath('.', '.env');
const comparison = await compareIgnoreFile('.', '../proposed.dockerignore');
const compose = await scanCompose('.', { files: ['compose.yaml', 'compose.production.yaml'] });
```

`scanContext`, `compareIgnoreFile`, and `scanCompose` return parsed JSON plus `exitCode` and `stderr`, including valid incomplete reports that exit with code 2. Exit code 1 is treated as a completed scan with policy findings by default. An exit code 2 is accepted only when the command emitted valid JSON explicitly marked incomplete; other runtime errors, invalid arguments and missing executables throw `BuildveilError`. `scanImage` and `generateSBOM` continue to throw on tool/runtime failures. Set `acceptFindings: false` to make policy findings reject the operation.

The SDK invokes the executable with argument arrays and does not pass user input through a shell. Output is bounded by `maxBuffer` (64 MiB by default), and process execution is bounded by `timeout` (five minutes by default).
