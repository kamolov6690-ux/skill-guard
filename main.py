from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from scanner import check_skill, scan_text

app = FastAPI(
    title="SkillGuard",
    description="Multi-layer security scanner for AI Agent Skills (normalization + capability flow + semantic judge)",
    version="1.0.0",
)


class ScanRequest(BaseModel):
    name: str = "inline-skill"
    content: str
    deep: bool = False


@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html>
      <head>
        <title>SkillGuard by LetiengGroup</title>
        <style>
          body { font-family: sans-serif; max-width: 850px; margin: 40px auto; padding: 0 16px; }
          textarea { width: 100%; height: 180px; font-family: monospace; padding: 8px; }
          button { padding: 10px 18px; font-size: 16px; cursor: pointer; margin-top: 10px; }
          pre { background: #f4f4f4; padding: 12px; border-radius: 8px; overflow-x: auto; }
          .row { margin-top: 8px; }
        </style>
      </head>
      <body>
        <h1>🛡️ SkillGuard</h1>
        <p>Multi-layer security scanner for AI Agent Skills (<code>SKILL.md</code>).</p>

        <h2>Scan a SKILL.md</h2>
        <textarea id="skillText" placeholder="# Skill: My Skill&#10;Does something useful..."></textarea>
        <div class="row">
          <label><input type="checkbox" id="deepMode"> Deep semantic analysis</label>
        </div>
        <button onclick="scanSkill()">Scan Skill</button>
        <pre id="result">Result will appear here...</pre>

        <h2>Links</h2>
        <ul>
          <li><a href="/docs">API Documentation</a></li>
          <li><a href="/hello">Health Check</a></li>
          <li><a href="/check/good-skill">Check example skill</a></li>
          <li><a href="/badge/good-skill">Example SVG Badge</a></li>
        </ul>

        <script>
          async function scanSkill() {
            const content = document.getElementById("skillText").value;
            const deep = document.getElementById("deepMode").checked;
            const res = await fetch("/scan", {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({name: "web-skill", content: content, deep: deep})
            });
            const data = await res.json();
            document.getElementById("result").textContent = JSON.stringify(data, null, 2);
          }
        </script>
      </body>
    </html>
    """


@app.get("/hello")
def say_hello():
    return {"message": "SkillGuard is up! Skill registry is running."}


@app.post("/scan")
def scan_skill(request: ScanRequest):
    return scan_text(request.name, request.content, deep=request.deep)


@app.get("/check/{skill_name}")
def check_skill_route(skill_name: str, deep: bool = False):
    return check_skill(skill_name, deep=deep)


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