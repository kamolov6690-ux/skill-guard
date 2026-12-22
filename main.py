from fastapi import FastAPI
from scanner import check_skill

app = FastAPI(title="SkillGuard", version="0.5.0")


@app.get("/hello")
def say_hello():
    return {"message": "SkillGuard открыт! Склад навыков работает."}


@app.get("/check/{skill_name}")
def check_skill_route(skill_name: str):
    return check_skill(skill_name)