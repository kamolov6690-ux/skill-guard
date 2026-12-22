from fastapi import FastAPI, Response
from scanner import check_skill

app = FastAPI(
    title="SkillGuard",
    description="Security scanner and registry for AI Agent Skills",
    version="0.7.0",
)


@app.get("/hello")
def say_hello():
    return {"message": "SkillGuard is up! Skill registry is running."}


@app.get("/check/{skill_name}")
def check_skill_route(skill_name: str):
    return check_skill(skill_name)


@app.get("/badge/{skill_name}")
def skill_badge(skill_name: str):
    result = check_skill(skill_name)
    status = result.get("status", "ERROR")
    score = result.get("score", 0)

    if status == "SAFE":
        color = "#2ea44f"
        right = f"SAFE {score}"
    elif status == "DANGEROUS":
        color = "#d73a49"
        right = f"RISK {score}"
    else:
        color = "#6a737d"
        right = "ERROR"

    left_text = "SkillGuard"
    right_text = right
    left_w = 78
    right_w = 76
    total_w = left_w + right_w

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="{left_text}: {right_text}">
  <title>{left_text}: {right_text}</title>
  <rect width="{left_w}" height="20" fill="#555"/>
  <rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="{left_w / 2}" y="14">{left_text}</text>
    <text x="{left_w + right_w / 2}" y="14">{right_text}</text>
  </g>
</svg>"""
    return Response(content=svg, media_type="image/svg+xml")