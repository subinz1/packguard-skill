# 📦 PackGuard

[![CI](https://github.com/subinz1/packguard-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/subinz1/packguard-skill/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Registries: npm & PyPI](https://img.shields.io/badge/registries-npm%20%7C%20PyPI-orange.svg)](#)

A pre-flight dependency checker for npm and PyPI packages used by AI coding agents.

AI coding models (Claude Code, Cursor, Copilot, ChatGPT, Cline) frequently invent plausible-sounding packages that **do not exist** on official registries. Attackers exploit this behavior by **slopsquatting**—registering commonly hallucinated package names containing malicious payloads or credential stealers.

**PackGuard** audits package manifests (`package.json`, `requirements.txt`, `pyproject.toml`) and source code imports before code is executed or installed.

---

## What it checks

PackGuard looks for registry 404s and names similar to a small catalog of popular packages. Registry timeouts and packages absent from the offline catalog are reported as unverified; they do not pass the audit.

These are heuristics, not a security guarantee. A package can exist on a registry and still be malicious, and name similarity alone cannot establish intent. Review the publisher and source separately. Python import names may differ from their distribution names.
Names listed in dependency manifests are checked as packages even when they
match a Python or Node.js built-in; built-ins are excluded only when scanning
source imports.

---

## 🚀 Quick Start

### 1. Installation
```bash
# Add as an Agent Skill
npx skills add subinz1/packguard-skill

# Or clone for the CLI examples below
git clone https://github.com/subinz1/packguard-skill.git
cd packguard-skill
```

### 2. Audit Dependencies
```bash
# Audit a project's manifests and imports
./bin/packguard audit /path/to/project

# Audit manifests only
./bin/packguard audit /path/to/project --no-code

# Fast offline audit using local cache & popular catalog
./bin/packguard audit /path/to/project --offline

# Machine-readable JSON output for CI pipelines
./bin/packguard audit /path/to/project --json
```

### 3. Check Single Package
```bash
./bin/packguard check fastapi-jwt-auth --pypi
./bin/packguard check react-virtual-multiselect --npm
```

### 4. Git Pre-Commit Hook
```bash
cd /path/to/project
/path/to/packguard-skill/bin/packguard --install-hook
```

The installer will not overwrite an existing hook. Its offline check may report
uncached packages as unverified.

---

## 🏗️ Architecture

The auditor extracts supported dependency names, filters known standard-library
modules, checks registry or cache results, and reports close matches to its
popular-package catalog. Offline catalog matches are not live registry checks.
Manifest and import extraction is heuristic; the current `pyproject.toml`
parser handles basic dependency arrays rather than every TOML dependency form.
Verify dependency coverage separately.
Basic `[dependency-groups]` arrays and group includes are also checked.
Malformed or unsupported dependency arrays fail the audit instead of being
silently accepted.
Local `-r` requirements includes are followed recursively; missing, cyclic, or
remote includes fail the audit instead of being silently ignored.
Editable, local, and direct-URL requirements are reported as unsupported; a
registry lookup cannot verify the contents of those sources.
Likewise, npm dependencies using local, Git, URL, workspace, or alias sources
are reported as unsupported rather than verified by their manifest name.

---

## 📄 License

MIT © 2026 Subin George
