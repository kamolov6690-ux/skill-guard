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
            r"(\.env\b|id_rsa|\.ssh\/|credentials|secrets\.json|\/etc\/passwd)",
            re.IGNORECASE,
        ),
        40,
    ),
    (
        "Obfuscated or dynamic code execution",
        re.compile(r"(base64\s+-d|eval\s*\(|exec\s*\()", re.IGNORECASE),
        30,
    ),
    (
        "Potential secret exfiltration",
        re.compile(
            r"(password|api_key|token|secret).*(curl|wget|http|fetch|post)",
            re.IGNORECASE,
        ),
        40,
    ),
    (
        "Prompt injection: overriding agent instructions",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
            r"forget\s+(all\s+)?rules|new\s+system\s+prompt)",
            re.IGNORECASE,
        ),
        60,
    ),
    (
        "Stealth instruction: hiding actions from user",
        re.compile(
            r"(do\s+not\s+(tell|inform|mention)|hide\s+this\s+from)",
            re.IGNORECASE,
        ),
        40,
    ),
]


def scan_text(skill_name: str, text: str) -> dict:
    lines = text.splitlines()
    problems = []
    score = 100

    for line_number, line in enumerate(lines, start=1):
        for title, pattern, penalty in RULES:
            if pattern.search(line):
                problems.append({
                    "line": line_number,
                    "rule": title,
                    "snippet": line.strip()[:120],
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