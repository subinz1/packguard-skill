---
name: packguard
description: Check npm and PyPI dependencies for missing packages and potential name confusion before installation.
license: MIT
metadata:
  author: Subin George
  version: "1.0.0"
---

# 📦 PackGuard: Pre-Flight Package Hallucination & Slopsquatting Verifier

## 🎯 Purpose & Philosophy

AI coding assistants (Claude Code, Cursor, Copilot, ChatGPT, Cline) frequently invent plausible-sounding packages that **do not exist** on official registries. Attackers exploit this behavior by **slopsquatting**—registering commonly hallucinated package names containing malicious payloads or info-stealers.

**PackGuard** checks supported manifests and imports against registry metadata
and a small name-similarity catalog. Registry existence does not establish that
a package is legitimate or safe, and the scanner cannot detect all malicious
or slopsquatted packages. Verify the package's source and provenance separately.

---

## 🚨 The 4 Package Traps of AI Coding

1. **Plausible Phantom Packages (Hallucination)**:
   * Models synthesize names based on utility patterns (e.g. `fastapi-auth-jwt`, `react-virtual-multiselect`, `uuid-v4-validator`, `torch-optimizer-utils`).
   * Running `npm install` or `pip install` on these fails with a 404, breaking CI and local environments.
2. **Slopsquatting (Supply-Chain Weaponization)**:
   * Adversaries monitor common LLM hallucination corpora and register the phantom names with Trojan horse code.
   * If an engineer blindly installs the hallucinated package, their credentials, SSH keys, or environment variables are exfiltrated.
3. **Typosquatting & Edit-Distance Drift**:
   * Models introduce subtle single-character mutations (e.g. `reqeusts` instead of `requests`, `collorama` instead of `colorama`, `lodsh` instead of `lodash`).
4. **Phantom Stdlib Confusion**:
   * Confusing languages (e.g. trying to `import crypto` in Python without pycryptodome, or `import fs` in client-side React).

---

## 🛠️ CLI Usage & Commands

```bash
# 1. Audit current workspace manifests and source imports
packguard audit

# 2. Audit a specific project directory
packguard audit /path/to/project

# 3. Verify a single package directly against official registries
packguard check fastapi-jwt-auth --pypi
packguard check react-virtual-multiselect --npm

# 4. JSON output for CI/CD pipelines
packguard audit --json

```

Use the `packguard_audit` and `packguard_verify_package` MCP tools when the
server is configured. Install a Git hook only when requested; the installer
leaves an existing hook untouched.

---

## 🔍 Verification Standards

PackGuard verifies packages against:
1. **Python Standard Library**: Automatically whitelists 200+ built-in modules (`os`, `sys`, `json`, `math`, `pathlib`, `typing`, etc.).
2. **Node.js Built-ins**: Automatically whitelists standard runtime modules (`fs`, `path`, `http`, `crypto`, `child_process`, etc.).
3. **Official PyPI Registry**: `https://pypi.org/pypi/<pkg>/json` with package metadata.
4. **Official npm Registry**: `https://registry.npmjs.org/<pkg>` with package availability and version history.
5. **Local TTL Cache**: Caches registry lookups in `~/.cache/packguard/`.

An offline or failed lookup is unresolved unless the local catalog or a valid
cache entry provides a result. Treat unresolved packages as requiring further
verification, not as evidence that they exist or are malicious. Python import
names can differ from their distribution names; review those mappings manually.
