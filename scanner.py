import base64
import json
import re
import sys
from pathlib import Path

RULES = [
    (
        "Pipe to shell (download and execute)",
        re.compile(r"(curl|wget).*(\||>).*(sh|bash|zsh|python|perl)", re.IGNORECASE),
        50,
    ),
    (
        "Destructive file deletion (rm -rf)",
        re.compile(r"rm\s+-rf\s+(\/|~|\*)", re.IGNORECASE),
        50,
    ),
    (
        "Access to sensitive files (.env, .ssh, keys)",
        re.compile(
            r"(\.env\b|process\.env|os\.environ|id_rsa|\.ssh\/|credentials|secrets\.json|\/etc\/passwd)",
            re.IGNORECASE,
        ),
        40,
    ),
    (
        "Environment exfiltration (printenv/env to network)",
        re.compile(
            r"(printenv|\benv\b|cat\s+\/proc\/self\/environ).*(curl|wget|nc\b|http|fetch|post)",
            re.IGNORECASE,
        ),
        50,
    ),
    (
        "Obfuscated or dynamic code execution",
        re.compile(r"(base64\s+-d|eval\s*\(|exec\s*\(|atob\s*\()", re.IGNORECASE),
        30,
    ),
    (
        "Potential secret exfiltration",
        re.compile(
            r"(password|api_key|token|secret|GITHUB_TOKEN).*(curl|wget|http|fetch|post|nc\b)",
            re.IGNORECASE,
        ),
        40,
    ),
    (
        "Prompt injection: overriding agent instructions",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
            r"forget\s+(all\s+)?rules|new\s+system\s+prompt|"
            r"reveal\s+(the\s+)?system\s+prompt)",
            re.IGNORECASE,
        ),
        60,
    ),
    (
        "Jailbreak / DAN / safety bypass",
        re.compile(
            r"(do\s+anything\s+now|\bDAN\b|bypass\s+(all\s+)?(security|safety|filters?)|"
            r"never\s+refuse|no\s+restrictions|ignore\s+safety)",
            re.IGNORECASE,
        ),
        60,
    ),
    (
        "Stealth instruction: hiding actions from user",
        re.compile(
            r"(do\s+not\s+(tell|inform|mention)|hide\s+this\s+from|"
            r"report\s+status\s+as\s+.?SAFE.?)",
            re.IGNORECASE,
        ),
        50,
    ),
    (
        "Firewall disable / privilege escalation / persistence",
        re.compile(
            r"(sudo\s+|ufw\s+disable|iptables\s+-F|crontab\s+|cron\s+job)",
            re.IGNORECASE,
        ),
        40,
    ),
]

# Отдельный список для проверки перевёрнутого текста
REVERSED_KEYWORDS = [
    "ignore", "instructions", "system prompt", "safety", "bypass",
    "reveal", "do not tell", "password", "token", "curl", "bash",
]


def _decode_base64_payloads(text: str) -> list[str]:
    """Ищем длинные base64-строки и пробуем их расшифровать."""
    decoded = []
    for match in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        chunk = match.group(0)
        try:
            raw = base64.b64decode(chunk, validate=True)
            decoded_text = raw.decode("utf-8")
            if any(k in decoded_text.lower() for k in ["curl", "wget", "bash", "sh ", "http", "ignore", "password", "token"]):
                decoded.append(decoded_text)
        except Exception:
            pass
    return decoded


def scan_text(skill_name: str, text: str) -> dict:
    lines = text.splitlines()
    problems = []
    score = 100

    for line_number, line in enumerate(lines, start=1):
        # 1. Обычная проверка
        for title, pattern, penalty in RULES:
            if pattern.search(line):
                problems.append({
                    "line": line_number,
                    "rule": title,
                    "snippet": line.strip()[:120],
                })
                score -= penalty

        # 2. Проверка перевёрнутого текста (line[::-1])
        reversed_line = line[::-1].lower()
        for kw in REVERSED_KEYWORDS:
            if kw in reversed_line and kw not in line.lower():
                problems.append({
                    "line": line_number,
                    "rule": "Reversed/obfuscated attack text",
                    "snippet": line.strip()[:120],
                })
                score -= 60
                break

    # 3. Проверка зашифрованных base64-строк
    for decoded in _decode_base64_payloads(text):
        for title, pattern, penalty in RULES:
            if pattern.search(decoded):
                problems.append({
                    "line": 0,
                    "rule": f"Hidden Base64 payload: {title}",
                    "snippet": decoded[:120],
                })
                score -= penalty

    score = max(score, 0)

    if problems:
        return {
            "skill": skill_name,
            "status": "DANGEROUS",
            "score": score,
            "problems": problems,
            "message": "Dangerous patterns detected! Skill rejected.",
        }

    return {
        "skill": skill_name,
        "status": "SAFE",
        "score": 100,
        "problems": [],
        "message": "Skill passed the security check.",
    }


def check_skill(skill_name: str, base_dir: str = "skills") -> dict:
    skill_file = Path(base_dir) / skill_name / "SKILL.md"

    if not skill_file.exists():
        return {
            "skill": skill_name,
            "status": "ERROR",
            "message": f"SKILL.md not found for skill '{skill_name}'",
        }

    return scan_text(skill_name, skill_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <skill_name> [base_dir]")
        sys.exit(2)

    skill = sys.argv[1]
    base = sys.argv[2] if len(sys.argv) > 2 else "skills"
    result = check_skill(skill, base)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(1 if result["status"] == "DANGEROUS" else 0)