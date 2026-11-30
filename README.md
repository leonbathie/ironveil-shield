<div align="center">

# 🛡️ IronVeil

**Multi-Layer Anti-Reverse-Engineering & Anti-AI-Agent (`anti-rea`) Hardening Toolkit**

*Audit builds, strip semantic leaks, harden client artifacts, and deploy runtime anti-debug guards — built to resist automated AI reverse-engineering agents (REA) and traditional static/dynamic analyzers.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-success.svg)](#)
[![CI Status](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions&logoColor=white)](.github/workflows/anti-rea-ci.yml)

</div>

---

## Why IronVeil?

Modern AI-powered reverse-engineering tools (such as **REA — Reverse Engineer Anything**, coupled with Ghidra, IDA Pro, JADX, or Electron extractors) rely heavily on **semantic context**: unminified code, source maps, debug symbols, plain-text strings, hardcoded secrets, and predictable runtime behavior.

**IronVeil** acts as an automated **DevSecOps shield** before you ship:
1. **Exposes & scores** reverse-engineering leaks in your build output.
2. **Hardens & strips** client artifacts to starve static analyzers and LLMs of readable context.
3. **Injects runtime guards** (JavaScript & C/C++) to detect debuggers, hooks, and tampering.

```mermaid
flowchart LR
    A["Build Output (dist/)"] --> B["1. ironveil audit"]
    B -->|Score & Leaks| C["2. ironveil harden"]
    C --> D["Stripped & Hardened Build"]
    E["3. ironveil init-guard"] --> F["Runtime JS + C/C++ Guards"]
    D --> G["Production Release"]
    F --> G
```

---

## Features

| Module | Capability | Target Threat |
| :--- | :--- | :--- |
| **`audit`** | Auto-detects Web, Electron, Android, iOS, .NET, Native & Python stacks; scans for `.map`, `.pdb`, `.dSYM`, `.asar`, `.env`, hardcoded secrets, `android:debuggable`, disabled R8/ProGuard | AI context extraction, secret leaks, symbol recovery |
| **`harden`** | Strips debug/map/env files, strips comments in JS/HTML/CSS/Python/Shell, encodes ASCII string literals | Static string dumping, LLM code comprehension |
| **`js-guard.js`** | Detects hooked native APIs (`fetch`, `JSON.stringify`), DevTools timing anomalies, neuters `console` | Dynamic browser/Electron inspection & hooking |
| **`native-guard.h`** | Cross-platform anti-debug (`IsDebuggerPresent`, `TracerPid`, `sysctl P_TRACED`) | Ghidra/IDA/x64dbg/LLDB dynamic attachment |
| **`python-guard.py`** | Detects `sys.gettrace()`, `debugpy`/`pydevd`, `TracerPid`, and step-debug timing anomalies | Python script & backend debugging |
| **`android-guard.kt` & `.pro`** | Runtime `Debug.isDebuggerConnected()` + `TracerPid` check + aggressive R8/ProGuard rules | JADX + AI Android APK decompilation |
| **GitHub Actions CI** | Automated `audit` gate on every push and pull request | Accidental release of unhardened builds |

---

## Quick Start

### 1. Audit your build
```bash
node bin/anti-rea.js audit ./dist
```
Use `--strict` in CI/CD pipelines to fail the build (`exit 1`) if any `CRITICAL` or `HIGH` leak is found:
```bash
node bin/anti-rea.js audit ./dist --strict
```
Add `--json` for machine-readable output.

### 2. Harden your build artifacts
```bash
node bin/anti-rea.js harden ./dist --out ./dist-hardened
```
*(Optional: pass `--no-encode-strings` to keep string literals unencoded.)*

### 3. Deploy runtime guards
```bash
node bin/anti-rea.js init-guard ./src/security
```
This copies:
- `js-guard.js` — Ready for Web, Node.js, or Electron.
- `native-guard.h` — Header-only C/C++ guard for Windows, Linux, and macOS.

---

## Threat Model & Architectural Reality

> [!IMPORTANT]
> **No client-side protection can make reverse engineering 100% impossible.** Any code executed on an end-user's CPU or browser can eventually be observed dynamically.
>
> **IronVeil** dramatically raises the cost of automated analysis and blocks naive/AI-assisted cloning. For **absolute protection** of proprietary algorithms, AI prompts, licensing logic, or API keys, **always keep them on a backend server** behind authenticated endpoints.

### Recommended Stack Hardening Matrix

| Stack | Recommended Complementary Protections |
| :--- | :--- |
| **Electron / Node.js** | Compile critical JS to V8 bytecode (`bytenode`) or native N-API addons (C++/Rust) + `ironveil harden` |
| **Web / React / Vue** | Disable source maps in prod + `javascript-obfuscator` / WASM for sensitive logic + `js-guard.js` |
| **Android (Kotlin/Java)** | Enable R8/ProGuard full mode + move core logic to NDK (`.so` stripped) + `native-guard.h` |
| **C / C++ / Rust** | Compile with `-O3 -s -fvisibility=hidden` (GCC/Clang) or `/O2 /GL` without `.pdb` (MSVC) + `native-guard.h` |
| **.NET / C#** | Publish as `NativeAOT` or apply IL virtualization/obfuscation |

---

## Development & Tests

```bash
npm test
```

## License

Released under the [MIT License](LICENSE).
