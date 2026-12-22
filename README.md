# 🛡️ SkillGuard

[![SkillGuard Check](https://github.com/kamalov6690-ux/skill-guard/actions/workflows/skillguard.yml/badge.svg)](https://github.com/kamalov6690-ux/skill-guard/actions/workflows/skillguard.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Security scanner and verification layer for AI Agent Skills (`SKILL.md`).**

AI agents increasingly rely on external "skills" — Markdown instructions that tell an agent how to use tools, run scripts, or process data. But an untrusted `SKILL.md` can hide:

- 🧨 pipe-to-shell payloads (`curl ... | sh`)
- 🔑 secret exfiltration (`.env`, `~/.ssh/id_rsa`, API keys)
- 🧠 prompt injections ("ignore previous instructions...")
- 🕵️ stealth commands ("do not tell the user...")

**SkillGuard** scans skills before you trust them — locally, via API, or automatically in GitHub Actions.

---

## ✨ Features

- **Rule-based static analysis** with line numbers and human-readable reports
- **Prompt-injection detection** tailored for AI agents
- **FastAPI service** (`/check/{skill_name}`)
- **CLI mode** (`python scanner.py <skill> [base_dir]`)
- **GitHub Actions workflow** that blocks dangerous skills automatically
- **Automated unit tests** with malicious fixtures

---

## 🚀 Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt

###2. Run the CLI scanner
python -m uvicorn main:app --reload

###3. Run the API server
python test_scanner.py


---
🛡️badge:
![SkillGuard Badge](https://skill-guard-production.up.railway.app/badge/good-skill)