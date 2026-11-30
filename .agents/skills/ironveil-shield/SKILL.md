---
name: ironveil-shield
description: Audit production builds with IronVeil Shield and prevent private source, credentials, source maps, and diagnostic captures from reaching client releases. Use when asked to harden a release, check what reverse-engineering tools such as REA could recover, review client/server separation, or add an IronVeil release check to CI.
---

# IronVeil Shield

Identify the exact directory or supported package the project publishes. Inspect the project’s build and release configuration before choosing the target.

Use the project’s existing trusted `ironveil-shield` installation. If the CLI is unavailable, locate a trusted checkout of IronVeil Shield separately. Keep the working directory in the application project and replace `../ironveil` below with the checkout path.

```sh
npm ci --prefix ../ironveil --ignore-scripts
node ../ironveil/bin/anti-rea.js check-release ./dist --json
```

Run the check against the built output. Use the project’s client policy when available. For an esbuild client with private source directories, use the metafile from the same build. From esbuild’s working directory, pass `--esbuild-metafile` with `--client-policy`. Keep both inputs outside the published directory.

```sh
ironveil-shield check-release ./dist --json
ironveil-shield check-release ./dist --client-policy ./ironveil.client-policy.json --json
```

Use the `passed`, `findings`, and `skippedFiles` fields. A failed check or missing coverage blocks release. Report rule IDs and affected paths without copying credential values, source contents, or private markers. For opaque packages, check the exact staging directory before packing and state which formats remained outside the scan.

When asked to fix an issue, change the build inputs or staging rules, rebuild, and check the same output the release pipeline will publish. When asked to integrate IronVeil, add the check between the build and publish steps. Keep private implementations and authorization on the server. Code delivered to a client remains inspectable.
