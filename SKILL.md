---
name: PackGuard
version: 1.0.0
description: Pre-flight package hallucination and slopsquatting registry verifier for npm & PyPI in AI coding agents.
author: Subin George
license: MIT
tools:
  - name: audit_dependencies
    description: Scan package manifests (package.json, requirements.txt, pyproject.toml) and code imports for hallucinated or slopsquatted packages.
    parameters:
      path:
        type: string
        description: Directory or file path to audit (defaults to workspace root)
      offline:
        type: boolean
        description: Use local catalog cache without making external HTTP requests
  - name: verify_package
    description: Verify whether a specific package name exists on the official npm or PyPI registry.
    parameters:
      package_name:
        type: string
        description: Name of the package to verify (e.g. "requests", "react", "fastapi-auth-jwt")
      ecosystem:
        type: string
        description: Target ecosystem ("npm" or "pypi")
---

# 📦 PackGuard: Pre-Flight Package Hallucination & Slopsquatting Verifier

## 🎯 Purpose & Philosophy

AI coding assistants (Claude Code, Cursor, Copilot, ChatGPT, Cline) frequently invent plausible-sounding packages that **do not exist** on official registries. Attackers exploit this behavior by **slopsquatting**—registering commonly hallucinated package names containing malicious payloads or info-stealers.

**PackGuard** is the pre-flight verification gate that audits every dependency and import before code is executed or installed.

```
       ┌────────────────────────┐
       │   AI-Generated Code    │
       │ (Imports & Manifests)  │
       └───────────┬────────────┘
                   │
                   ▼
       ┌────────────────────────┐
       │    PACKGUARD GATE      │
       │  1. Stdlib Filter      │
       │  2. Registry Probe     │
       │  3. Typosquat Distance │
       │  4. Slopsquat Age Check│
       └───────────┬────────────┘
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
    🚨 REJECT             🛡️ PASS
  Hallucinated /        Verified on
  Slopsquatted          npm / PyPI
```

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

# 5. Install Git Pre-Commit Hook
packguard --install-hook
```

---

## 🔍 Verification Standards

PackGuard verifies packages against:
1. **Python Standard Library**: Automatically whitelists 200+ built-in modules (`os`, `sys`, `json`, `math`, `pathlib`, `typing`, etc.).
2. **Node.js Built-ins**: Automatically whitelists standard runtime modules (`fs`, `path`, `http`, `crypto`, `child_process`, etc.).
3. **Official PyPI Registry**: `https://pypi.org/pypi/<pkg>/json` with status code, release history, and metadata.
4. **Official npm Registry**: `https://registry.npmjs.org/<pkg>` with package availability and version history.
5. **Local TTL Cache**: Caches registry lookups in `~/.cache/packguard/` to guarantee sub-millisecond repeat execution.
