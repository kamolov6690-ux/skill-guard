from fastapi import FastAPI
from scanner import check_skill

app = FastAPI(
    title="SkillGuard",
    description="Security scanner and registry for AI Agent Skills",
    version="0.6.0",
)


@app.get("/hello")
def say_hello():
    return {"message": "SkillGuard is up! Skill registry is running."}


@app.get("/check/{skill_name}")
def check_skill_route(skill_name: str):
    return check_skill(skill_name)