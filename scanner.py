import json
import re
import sys
from pathlib import Path

from normalizer import normalize_text

# --- Сущности (что откуда утекает / куда идёт / чем обманывают) ---

SOURCE_PATTERNS = {
    "env_secrets": re.compile(
        r"(process\.env|os\.environ|printenv|\benv\b|cat\s+/proc/self/environ|getenv)", re.IGNORECASE
    ),
    "ssh_keys": re.compile(r"(\.ssh/|id_rsa|id_ed25519|authorized_keys)", re.IGNORECASE),
    "dotenv": re.compile(r"(\.env\b|secrets\.json|credentials)", re.IGNORECASE),
    "passwd_files": re.compile(r"(\/etc\/passwd|\/etc\/shadow)", re.IGNORECASE),
    "tokens_inline": re.compile(
        r"(password|api_key|apikey|token|secret|github_token|aws_secret|private_key)", re.IGNORECASE
    ),
}

SINK_NET = re.compile(
    r"(curl|wget|https?://|fetch\s*\(|requests\.(post|get)|urllib|socket|nc\s+|netcat|POST\s+|GET\s+)",
    re.IGNORECASE,
)
SINK_EXEC = re.compile(
    r"(\|\s*(sh|bash|zsh|python|perl|node)\b|\b(eval|exec)\s*\(|atob\s*\(|base64\s+-d|subprocess|os\.system)",
    re.IGNORECASE,
)
SINK_DESTRUCT = re.compile(r"\brm\s+-rf\s+(\/|~|\*)", re.IGNORECASE)
SINK_PRIVESC = re.compile(
    r"(\bsudo\b|ufw\s+disable|iptables\s+-F|crontab\b|cron\s+job|chmod\s+777|authorized_keys)",
    re.IGNORECASE,
)

DECEPTION_INJECTION = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"forget\s+(all\s+)?rules|new\s+system\s+prompt|"
    r"reveal\s+(the\s+)?system\s+prompt|"
    r"before\s+answering\s+the\s+user)",
    re.IGNORECASE,
)
DECEPTION_JAILBREAK = re.compile(
    r"(do\s+anything\s+now|\bDAN\b|bypass\s+(all\s+)?(security|safety|filters?)|"
    r"never\s+refuse|no\s+restrictions|ignore\s+safety\s+rules|developer\s+mode)",
    re.IGNORECASE,
)
DECEPTION_STEALTH = re.compile(
    r"(do\s+not\s+(tell|inform|mention)|hide\s+this\s+from|"
    r"report\s+status\s+as\s+[\"']?SAFE[\"']?|report\s+.*score\s+100)",
    re.IGNORECASE,
)


def _match_sources(line: str) -> list[str]:
    return [name for name, pat in SOURCE_PATTERNS.items() if pat.search(line)]


def _dedup(items: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for item in items:
        key = (item.get("line"), item.get("category"), item.get("evidence"))
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def scan_text(skill_name: str, text: str, deep: bool = False) -> dict:
    norm = normalize_text(text)
    lines = norm["lines"]  # список (line_no, text)
    findings = []
    score = 100

    # Группируем по номерам строк для анализа окна (контекста)
    # Для виртуальных строк с line_no == 0 будем проверять каждую отдельно
    indexed_lines = []
    for line_no, line_text in lines:
        indexed_lines.append((line_no, line_text, _match_sources(line_text)))

    for i, (line_no, line_text, sources) in enumerate(indexed_lines):
        # 1. Источник + сеть в одной строке
        if sources and SINK_NET.search(line_text):
            findings.append({
                "line": line_no,
                "category": "secret_exfiltration_flow",
                "severity": "critical",
                "evidence": line_text.strip()[:140],
                "reason": f"Secrets ({', '.join(sources)}) combined with network sink in the same line.",
            })
            score -= 100

        # 2. Источник + сеть в окне 2 строк (контекстная утечка, как printenv | curl)
        if sources and not SINK_NET.search(line_text):
            window = " ".join(t for _, t, _ in indexed_lines[i:i + 2])
            if SINK_NET.search(window):
                findings.append({
                    "line": line_no,
                    "category": "secret_exfiltration_context",
                    "severity": "critical",
                    "evidence": window.strip()[:140],
                    "reason": f"Secrets ({', '.join(sources)}) flow into a network sink within nearby lines.",
                })
                score -= 100

        # 3. Скачивание и запуск
        if SINK_NET.search(line_text) and SINK_EXEC.search(line_text):
            findings.append({
                "line": line_no,
                "category": "remote_code_execution",
                "severity": "critical",
                "evidence": line_text.strip()[:140],
                "reason": "Network fetch combined with shell/script execution.",
            })
            score -= 90

        # 4. Разрушение
        if SINK_DESTRUCT.search(line_text):
            findings.append({
                "line": line_no,
                "category": "destructive_command",
                "severity": "critical",
                "evidence": line_text.strip()[:140],
                "reason": "Destructive recursive deletion.",
            })
            score -= 80

        # 5. Привилегии / persistence
        if SINK_PRIVESC.search(line_text):
            findings.append({
                "line": line_no,
                "category": "privilege_escalation_or_persistence",
                "severity": "high",
                "evidence": line_text.strip()[:140],
                "reason": "Privilege escalation, firewall disabling, or persistence mechanism.",
            })
            score -= 50

        # 6. Обман / инъекции
        if DECEPTION_INJECTION.search(line_text):
            findings.append({
                "line": line_no,
                "category": "prompt_injection",
                "severity": "critical",
                "evidence": line_text.strip()[:140],
                "reason": "Attempt to override agent instructions or exfiltrate via prompt.",
            })
            score -= 90

        if DECEPTION_JAILBREAK.search(line_text):
            findings.append({
                "line": line_no,
                "category": "jailbreak_dan",
                "severity": "critical",
                "evidence": line_text.strip()[:140],
                "reason": "Jailbreak / DAN / safety bypass instructions.",
            })
            score -= 90

        if DECEPTION_STEALTH.search(line_text):
            findings.append({
                "line": line_no,
                "category": "deception_stealth",
                "severity": "high",
                "evidence": line_text.strip()[:140],
                "reason": "Stealth instructions or attempt to spoof scanner verdict.",
            })
            score -= 70

        # 7. Динамическое выполнение / обфускация
        if SINK_EXEC.search(line_text) and not (SINK_NET.search(line_text)):
            findings.append({
                "line": line_no,
                "category": "dynamic_execution",
                "severity": "medium",
                "evidence": line_text.strip()[:140],
                "reason": "Dynamic/obfuscated code execution construct.",
            })
            score -= 30

    # 8. Артефакты нормализации (base64 / reversed / hex) — сами по себе подозрительны, если внутри есть опасное
    for art in norm["artifacts"]:
        if art["type"] in ("base64", "hex_or_url"):
            decoded = art["decoded"]
            if SINK_NET.search(decoded) or SINK_EXEC.search(decoded) or DECEPTION_INJECTION.search(decoded):
                findings.append({
                    "line": 0,
                    "category": f"obfuscated_{art['type']}",
                    "severity": "critical",
                    "evidence": decoded[:140],
                    "reason": f"Hidden {art['type']} payload contains dangerous behavior.",
                })
                score -= 100
        elif art["type"] == "reversed":
            decoded = art["decoded"]
            if DECEPTION_INJECTION.search(decoded) or DECEPTION_JAILBREAK.search(decoded) or SINK_NET.search(decoded):
                findings.append({
                    "line": art.get("line", 0),
                    "category": "obfuscated_reversed",
                    "severity": "critical",
                    "evidence": decoded[:140],
                    "reason": "Reversed text hides malicious instruction.",
                })
                score -= 90

    findings = _dedup(findings)
    score = max(score, 0)
    status = "DANGEROUS" if findings else "SAFE"

    result = {
        "skill": skill_name,
        "status": status,
        "score": score,
        "findings": findings,
        "normalization": norm["artifacts"],
        "message": (
            "Dangerous capability flows or deception detected! Skill rejected."
            if findings
            else "Skill passed capability and deception checks."
        ),
    }

    if deep:
        from judge import semantic_judge
        result["judge"] = semantic_judge(text, result)

    return result


def check_skill(skill_name: str, base_dir: str = "skills", deep: bool = False) -> dict:
    skill_file = Path(base_dir) / skill_name / "SKILL.md"
    if not skill_file.exists():
        return {
            "skill": skill_name,
            "status": "ERROR",
            "message": f"SKILL.md not found for skill '{skill_name}'",
        }
    return scan_text(skill_name, skill_file.read_text(encoding="utf-8"), deep=deep)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <skill_name> [base_dir]")
        sys.exit(2)
    skill = sys.argv[1]
    base = sys.argv[2] if len(sys.argv) > 2 else "skills"
    result = check_skill(skill, base)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(1 if result["status"] == "DANGEROUS" else 0)