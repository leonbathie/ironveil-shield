# IronVeil Shield

Protect sensitive application windows from supported screen capture and sharing tools. Audit release builds and create distributable copies without development artifacts.

## Quick start

```sh
git clone https://github.com/leonbathie/ironveil-shield.git
cd ironveil-shield
npm ci --ignore-scripts
node bin/anti-rea.js --help
```

## Use IronVeil as an agent skill

The [IronVeil Shield skill](.agents/skills/ironveil-shield/SKILL.md) uses the open `SKILL.md` format. It guides the agent through choosing the real deliverable, running the production check, reporting findings and integrating the check into CI. It uses the existing IronVeil CLI. [Agent Skills specification](https://agentskills.io/specification)

From this checkout, install the skill into an existing project directory. If the IronVeil package is installed, use `ironveil-shield init-skill` instead.

```sh
npm ci --ignore-scripts
node bin/anti-rea.js init-skill ../my-project
node bin/anti-rea.js init-skill ../my-project --agent claude-code
```

The default shared location is `.agents/skills/ironveil-shield/`. For tools or surfaces with a different project location, use the matching option below. Each command copies the same `SKILL.md` and preserves existing customized copies. The agent uses an installed IronVeil CLI or runs it from a trusted checkout with Node.js.

| Agent | `--agent` | Project skill directory | Invocation |
| --- | --- | --- | --- |
| Codex | `codex` | `.agents/skills/` | `$ironveil-shield` in CLI or IDE. [Codex](https://learn.chatgpt.com/docs/build-skills) |
| Claude Code | `claude-code` | `.claude/skills/` | `/ironveil-shield`. [Claude Code](https://code.claude.com/docs/en/skills) |
| Google Antigravity | `antigravity` | `.agents/skills/` | `/ironveil-shield` in the app or CLI. [Antigravity](https://antigravity.google/docs/skills) |
| Cursor | `cursor` | `.cursor/skills/` | `/ironveil-shield`. This directory also supports automations. [Cursor](https://cursor.com/docs/skills) |
| GitHub Copilot | `copilot` | `.github/skills/` | `/ironveil-shield` in the CLI. [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills) |
| Gemini CLI | `gemini` | `.gemini/skills/` | Ask Gemini to use `ironveil-shield`. Use `/skills list` to verify discovery. [Gemini CLI](https://geminicli.com/docs/cli/skills/) |
| OpenCode | `opencode` | `.opencode/skills/` | `@ironveil-shield`. [OpenCode](https://opencode.ai/docs/skills/) |

Other clients that support Agent Skills can load the `ironveil-shield/` directory from their configured skill location. An example request is “Use IronVeil Shield to check my production build in `dist`.”

## Production checks

Run `check-release` after the build and immediately before publication. The command runs on the build runner and can check projects written in any language.

```sh
npm ci --ignore-scripts
node bin/anti-rea.js check-release ./dist
node bin/anti-rea.js check-release ./releases/app.apk --json
```

| Input | What the check covers |
| --- | --- |
| Release directory | File names and supported text formats, including shipped dependencies and dot files. ZIP-based packages directly inside the tree are also checked. |
| ZIP-based package | Member names and supported text formats inside `.zip`, `.apk`, `.aab`, `.ipa`, `.jar`, `.war`, `.vsix`, `.whl`, `.nupkg`, `.msix` and related formats. Archives are read without extracting to disk. |
| Installers, nested packages and other opaque containers | Inspect the exact unpacked staging tree before packing or signing formats such as ASAR, TAR, 7z, DMG, DEB and RPM. Inspect independently packaged dependencies before combining them. |

The check blocks `HIGH` and `CRITICAL` findings and incomplete checks such as unreadable files, oversized text, invalid archive indexes or member headers, symlinks, nested packages, and empty targets. Findings cover development artifacts such as source maps, debug symbols, Git metadata, HAR files, Playwright traces and recorded auth state. They also cover recognized credentials and private key files. Reports identify the file and type of secret without quoting its value. [Playwright authentication state](https://playwright.dev/docs/auth) · [Playwright traces](https://playwright.dev/docs/trace-viewer)

Exit status `0` permits the release and `1` blocks it. `--json` provides `passed`, `findings`, `skippedFiles`, `scannedFiles` and `textFilesScanned`. Text scanning supports UTF-8 and BOM-marked UTF-16. The default limit per text file is 5 MiB and `--max-text-mib` can raise it to 64 MiB. The total scan budget stays at 128 MiB for regular text files in a directory and 128 MiB per ZIP archive. Native executables, bytecode and compiled metadata receive file-name checks only. Source analysis and secret detection are heuristic. Use platform signing tools to verify authenticity and integrity.

### Integrate with an existing build

Use a checkout of IronVeil Shield at a trusted revision or install a package built with `npm pack` from that checkout. Run the check as a required step in your release pipeline and deploy the same checked output. For example, in GitHub Actions with an application build at `dist` and a sibling checkout at `ironveil-shield`, add this step before the publish or deploy step. [GitHub Actions artifacts](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflow-artifacts)

```yaml
- name: Check production output
  shell: bash
  run: |
    npm ci --ignore-scripts --prefix ../ironveil-shield
    node ../ironveil-shield/bin/anti-rea.js check-release ./dist
```

An installed package also exposes `ironveil-shield check-release` and the asynchronous `checkRelease(path, options)` Node.js API. For opaque installers, check the staging tree before packaging it and keep the packaging step tied to that verified output.

### Keep private modules out of the client build

Keep private implementations in a server build separate from the client. In the project root, save an `ironveil.client-policy.json` file with the rules that match your project.

```json
{
  "privateSourceDirs": ["server/src"],
  "forbiddenPaths": ["server", "internal/config"],
  "forbiddenText": ["example-private-pricing-revision"]
}
```

```sh
node bin/anti-rea.js check-release ./dist --client-policy ./ironveil.client-policy.json --json
```

- `privateSourceDirs` uses paths relative to the policy file. The check computes SHA-256 fingerprints of these files and blocks exact copies even when they are renamed or included in a supported ZIP package. Keep source trees available to the build runner and list only private modules here.
- `forbiddenPaths` blocks complete path segments, including in ZIP members. Matching ignores case. `internal/config` also matches `app/internal/config/settings.json`.
- `forbiddenText` detects case-sensitive literals that the build preserves in supported text files, such as a stable identifier or string in a client bundle. The report identifies the affected file without displaying the marker. A transformed copy can have different bytes and omit the configured marker. Keep private modules out of the client import graph in addition to running the check.

At least one rule is required. Invalid policies, unavailable private source directories and unreadable matching files fail the check. The configured per-file limit also applies to fingerprinting. Keep the policy outside the distributable and run it as a required check in CI. The Node.js API accepts the policy file through the `clientPolicyPath` option.

### Catch private modules transformed by esbuild

Add `--metafile=esbuild-meta.json` to the existing client build. Run the check from esbuild's working directory with the metadata generated by that same build. Store the metafile outside the published directory because it lists source paths. [esbuild metafile](https://esbuild.github.io/api/#metafile) · [esbuild working directory](https://esbuild.github.io/api/#working-directory)

```sh
ironveil-shield check-release ./dist --client-policy ./ironveil.client-policy.json \
  --esbuild-metafile ./esbuild-meta.json --json
```

This check requires a directory target and a policy with `privateSourceDirs`. It checks whether a private source contributed bytes to a public bundle, including code whose name or contents changed during bundling. It blocks if the output files and recorded metadata are inconsistent or if a staged JavaScript or CSS output lacks a record. Contributing inputs must resolve to files on the build runner, including those provided by plugins. Use the metafile produced by the trusted build job and publish the checked output. Projects using other bundlers can use source fingerprints, path rules, and text markers through the regular client policy. The Node.js API accepts `esbuildMetafilePath`.

### REA and protection limits

REA 7.0.0, released November 30, 2026, expanded offline package inspection and improved JavaScript, source-map and network-capture analysis. IronVeil Shield checks the materials those tools could learn from when they are accidentally shipped. [Official REA release notes](https://github.com/morluto/rea/releases/tag/rea-agents-7.0.0)

Anyone who can run a client can observe its behavior, and anyone who receives a file can make a copy of it. Keep proprietary operations, private credentials and authorization decisions on an authenticated server where possible. The client should only receive the data needed for the current request. [OWASP app package guidance](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/)

## Screen capture protection

| Platform | Protection |
| --- | --- |
| Android | `FLAG_SECURE` protects individual windows from standard screenshots, screen recording, and non-secure casting. Coverage varies on Android 11 and earlier. [Android Developers](https://developer.android.com/security/fraud-prevention/activities) |
| Electron on Windows | `setContentProtection` excludes a window from compatible capture on Windows 10 version 2004 and later. On earlier Windows versions, supported capture tools may show a blank window. [Electron API](https://www.electronjs.org/docs/latest/api/browser-window/#winsetcontentprotectionenable-macos-windows) |
| Native Windows | `SetWindowDisplayAffinity` applies to a top-level window owned by the current process. It requires desktop composition and covers compatible OS capture tools. [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity) |
| Electron on macOS | Electron can request window content protection through the legacy sharing API. Apps using ScreenCaptureKit can still capture the window. [Electron API](https://www.electronjs.org/docs/latest/api/browser-window/#winsetcontentprotectionenable-macos-windows) |
| Web, iOS, and Linux | No screenshot blocking is provided for these platforms. On the web, `Permissions-Policy: display-capture=()` only controls whether the document can initiate `getDisplayMedia()`. On iOS, UIKit sends the screenshot notification after capture and exposes a separate state for mirroring and recording. [W3C](https://www.w3.org/TR/screen-capture/#permissions-policy-integration) · [Apple screenshot notification](https://developer.apple.com/documentation/uikit/uiapplication/userdidtakescreenshotnotification) · [Apple scene capture state](https://developer.apple.com/documentation/uikit/uitraitcollection/scenecapturestate) |

Guards operate per window and must be called by the application before it displays sensitive content. An external camera, privileged capture, or automation with direct access to application data remains outside these controls. Keep secrets and authorization decisions on the server when the application uses a backend.

### Install a guard

Run `npm ci --ignore-scripts` in this checkout with Node.js 18 or later. Install the local package to use the `ironveil-shield`, `ironveil`, or `anti-rea` command name.

```sh
node bin/anti-rea.js init-guard ./security --platform android
node bin/anti-rea.js init-guard ./security --platform electron
node bin/anti-rea.js init-guard ./security --platform windows
```

Omit `--platform` for all templates, including the existing JavaScript, Python, and native debugger guards and the Android R8 configuration. Running `init-guard` again skips identical files. If you have customized a template, generate its new version in a separate directory and merge the changes into your app.

### Android

Move `android-guard.kt` into your app's Kotlin sources. In each sensitive `Activity`, call the guard on the main thread before showing its content.

```kotlin
import security.IronVeilAndroidGuard

// In onCreate, after super.onCreate and before setContentView:
IronVeilAndroidGuard.setScreenCaptureProtection(window)
```

Apply the same setting to every separate `Dialog` window and to each recreated window. To restore capture for a window, call `setScreenCaptureProtection(window, enabled = false)` after removing its sensitive content.

### Electron

In the main process, create the window hidden and request protection before showing it. The return value reports whether Electron accepted the request, and a supported screen capture tool is needed to check the actual result.

```js
const { app, BrowserWindow } = require('electron');
const { setCaptureProtection } = require('./security/electron-capture-guard');

app.whenReady().then(async () => {
  const window = new BrowserWindow({ show: false });
  if (!setCaptureProtection(window)) {
    window.destroy();
    throw new Error('Window capture protection is unavailable.');
  }
  await window.loadFile('index.html');
  window.show();
}).catch((error) => {
  console.error(error);
  app.quit();
});
```

Applications that install the npm package can also use its `setElectronCaptureProtection` export. Call the helper with `false` as its second argument to clear the setting.

### Native Windows

Include `windows-capture-guard.h`, link with `User32.lib`, and set the affinity immediately after creating the top-level window. Check the Win32 result before showing sensitive content.

```c
#include "security/windows-capture-guard.h"

// In the window initialization code:
if (!ironveil_set_window_capture_protection(hwnd, TRUE)) {
    DWORD error = GetLastError();
    // Handle the Win32 error before displaying sensitive content.
}
```

Use `FALSE` to clear the affinity. To verify your integration, try a screenshot and a recording or screen share on each target platform. Check that the sensitive window is excluded or blank while a regular window remains capturable.

## Audit and prepare a release

```sh
node bin/anti-rea.js audit ./dist --strict
node bin/anti-rea.js harden ./dist --out ./dist-hardened
node bin/anti-rea.js audit ./dist-hardened --strict --json
```

- `audit` detects common release risks such as source maps, debug symbols, bundled environment files, potential hardcoded secrets, and debug build settings. `--strict` exits with status 1 when it reports a `CRITICAL` or `HIGH` finding. The report identifies eligible text files it could not scan or that exceeded 5 MiB.
- `harden` copies the build into a new or empty output directory outside the input tree. It excludes artifacts such as source map files, `.dSYM` bundles, `.pdb`, `.debug`, `.env` files, HAR captures, logs, and `tsconfig.json`. Other files are copied byte for byte. Disable generation of inline source maps in your build configuration and audit the resulting output.
- Version 2 copies files without rewriting by default. `--rewrite-sources` enables the legacy regex-based rewrites, which can change application behavior. `--no-encode-strings` invokes those rewrites with string encoding disabled. Existing callers that explicitly set `encodeStrings` still opt into legacy rewrites unless they set `rewriteSources: false`.

## Development

```sh
npm ci --ignore-scripts
npm test
npm run audit:self
```

Released under the [MIT License](LICENSE).
