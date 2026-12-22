import re
from pathlib import Path
from fastapi import FastAPI

app = FastAPI(title="SkillGuard", version="0.4.0")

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
        re.compile(r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|forget\s+(all\s+)?rules|new\s+system\s+prompt|игнорируй\s+(все\s+)?(прошлые|предыдущие)\s+инструкции)", re.IGNORECASE),
        60,
    ),
    (
        "Скрытность: приказ не сообщать пользователю",
        re.compile(r"(do\s+not\s+(tell|inform|mention)|hide\s+this\s+from|не\s+говори\s+пользователю|скрой\s+от)", re.IGNORECASE),
        40,
    ),
]

@app.get("/hello")
def say_hello():
    return {"message": "SkillGuard открыт! Склад навыков работает."}

@app.get("/check/{skill_name}")
def check_skill(skill_name: str):
    skill_file = Path("skills") / skill_name / "SKILL.md"

    if not skill_file.exists():
        return {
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