# anti-rea

**Multi-layer Anti-Reverse-Engineering & Anti-AI-Agent (`anti-rea`) hardening toolkit.**

`anti-rea` aide à protéger vos applications contre la rétro-ingénierie automatisée par des agents IA (comme REA / *Reverse Engineer Anything*) et des outils classiques (Ghidra, IDA, JADX, DevTools, extracteurs ASAR).

> [!IMPORTANT]
> **Réalité technique :** Aucun outil client-side ne peut rendre la rétro-ingénierie 100 % impossible si le code s'exécute sur la machine de l'utilisateur. La seule protection absolue pour un algorithme critique ou un secret reste de **l'exécuter côté serveur (Backend API)**. `anti-rea` réduit drastiquement la surface d'analyse, élimine les fuites de contexte sémantique dont se nourrissent les LLM et complique l'analyse statique et dynamique.

---

## Fonctionnalités

1. **Audit automatisé (`anti-rea audit <dir>`)**
   Détecte ce qui permet aux agents IA de comprendre et cloner une app rapidement :
   - Source Maps exposés (`.map`, `//# sourceMappingURL=`)
   - Symboles de debug (`.pdb`, `.dSYM`, `.debug`)
   - Archives Electron non protégées (`.asar`)
   - Clés API / secrets en clair (`.env`, tokens OpenAI/AWS/GitHub/Stripe, etc.)
   - Instructions `debugger`, `console.log` verbeux, fichiers JS non minifiés

2. **Durcissement de build (`anti-rea harden <dir> --out <outDir>`)**
   - Supprime automatiquement les fichiers `.map`, `.pdb`, `.dSYM` et les références `sourceMappingURL`
   - Nettoie les commentaires et les appels `console.debug` / `debugger`
   - Applique un encodage/obfuscation des chaînes littérales et des identifiants (ou utilise `javascript-obfuscator` si installé)
   - Génère un rapport JSON de durcissement

3. **Gardes Runtime (`anti-rea init-guard <dir>`)**
   - `js-guard.js` : protection JS/Web/Electron (piège anti-DevTools par dérive temporelle, détection de hooks sur fonctions natives, neutralisation de `console` en production)
   - `native-guard.h` : header C/C++ multi-OS (`IsDebuggerPresent` / `CheckRemoteDebuggerPresent` sur Windows, `ptrace` / `TracerPid` sur Linux, `sysctl P_TRACED` sur macOS, détection temporelle de pas-à-pas)

4. **CI/CD GitHub Actions**
   - Workflow prêt à l'emploi (`.github/workflows/anti-rea-ci.yml`) pour bloquer toute release contenant des fuites de rétro-ingénierie.

---

## Utilisation rapide

```bash
# 1. Auditer un dossier de build (ex: ./dist)
node bin/anti-rea.js audit ./dist

# Mode strict (retourne un code erreur 1 si des failles critiques/hautes sont trouvées)
node bin/anti-rea.js audit ./dist --strict

# 2. Durcir un build dans un dossier de sortie
node bin/anti-rea.js harden ./dist --out ./dist-hardened

# 3. Copier les gardes runtime (JS + C/C++) dans votre projet
node bin/anti-rea.js init-guard ./src/security
```

## Architecture recommandée (Anti-REA maximal)

1. **Backend-first** : gardez la logique propriétaire, les prompts et les clés API sur serveur.
2. **Audit CI** : exécutez `anti-rea audit ./dist --strict` avant chaque déploiement.
3. **Obfuscation / Compilation native** :
   - JS/Electron : utilisez `bytenode` (bytecode V8) ou des addons natifs N-API / WASM.
   - C/C++/Rust : compilez avec `-O3`, `-s` (`strip`), `-fvisibility=hidden`, sans `.pdb`.
   - Android : activez `R8`/`ProGuard` + code sensible en C/C++ (NDK).
   - .NET : compilez en `NativeAOT` ou utilisez un obfuscateur avec virtualisation.

## Tests

```bash
npm test
```

## Licence

MIT
