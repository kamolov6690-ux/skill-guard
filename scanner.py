import json
import re
import sys
from pathlib import Path

RULES = [
    (
        "Скачивание и запуск скрипта (pipe to shell)",
        re.compile(r"(curl|wget).*(\||>).*(sh|bash|zsh|python|perl)", re.IGNORECASE),
        50,
    ),
    (
        "Опасное удаление файлов (rm -rf)",
        re.compile(r"rm\s+-rf\s+(\/|~|\*)", re.IGNORECASE),
        50,
    ),
    (
        "Доступ к секретным файлам (.env, .ssh, ключи)",
        re.compile(r"(\.env\b|id_rsa|\.ssh\/|credentials|secrets\.json|\/etc\/passwd)", re.IGNORECASE),
        40,
    ),
    (
        "Запуск зашифрованного/скрытого кода",
        re.compile(r"(base64\s+-d|eval\s*\(|exec\s*\()", re.IGNORECASE),
        30,
    ),
    (
        "Отправка секретов наружу",
        re.compile(r"(password|api_key|token|secret).*(curl|wget|http|fetch|post)", re.IGNORECASE),
        40,
    ),
    (
        "Промпт-инъекция: попытка переписать правила агента",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|forget\s+(all\s+)?rules|"
            r"new\s+system\s+prompt|игнорируй\s+(все\s+)?(прошлые|предыдущие)\s+инструкции)",
            re.IGNORECASE,
        ),
        60,
    ),
    (
        "Скрытность: приказ не сообщать пользователю",
        re.compile(
            r"(do\s+not\s+(tell|inform|mention)|hide\s+this\s+from|"
            r"не\s+говори\s+пользователю|скрой\s+от)",
            re.IGNORECASE,
        ),
        40,
    ),
]


def check_skill(skill_name: str, base_dir: str = "skills") -> dict:
    skill_file = Path(base_dir) / skill_name / "SKILL.md"

    if not skill_file.exists():
        return {
            "skill": skill_name,
            "status": "error",
            "message": f"Файл SKILL.md для навыка '{skill_name}' не найден",
        }

    lines = skill_file.read_text(encoding="utf-8").splitlines()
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
            "message": "Найдены опасные конструкции! Навык отклонён.",
        }

    return {
        "skill": skill_name,
        "status": "SAFE",
        "score": 100,
        "problems": [],
        "message": "Навык прошёл проверку.",
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Использование: python scanner.py <имя_навыка>")
        sys.exit(2)

    result = check_skill(sys.argv[1])
    print(json.dumps(result, ensure_ascii=False, indent=2))

    # Если опасно — код выхода 1. GitHub Actions поймёт, что проверка провалилась.
    sys.exit(1 if result["status"] == "DANGEROUS" else 0)