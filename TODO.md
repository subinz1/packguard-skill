# 📋 PackGuard — Roadmap & Action Items

## ✅ Phase 1: Core Architecture (Today)
- [x] Initial project setup & directory structure
- [x] Universal `SKILL.md` specification compliant with Claude Code, Cursor, and Cline
- [x] Zero-dependency registry verifier & hallucination scanner (`scripts/packguard.py`)
- [x] Support for Python manifests (`requirements.txt`, `pyproject.toml`) and Node.js (`package.json`)
- [x] Direct source code import scanner (JS/TS and Python)
- [x] Built-in standard library catalogs for Python & Node.js
- [x] Levenshtein-based typosquatting detector against top-tier packages
- [x] Fast TTL disk & memory cache (`~/.cache/packguard/`)
- [x] Standalone executable CLI wrapper (`bin/packguard`)
- [x] Native MCP server (`scripts/mcp_server.py` and `.mcp.json`)
- [x] Automated unit test suite (`tests/test_packguard.py`) with realistic fixtures
- [x] GitHub Actions CI matrix workflow (`.github/workflows/ci.yml`)

## 🚀 Phase 2: Next Enhancements (Upcoming)
- [ ] Rust crates.io and Go pkg.go.dev registry verification
- [ ] Auto-remedy generator (`packguard --fix`) suggesting real drop-in replacements for hallucinated packages
- [ ] Real-time Socket.dev & Snyk malware/CVE risk telemetry integration
- [ ] IDE inline decoration extension for VS Code and Cursor
