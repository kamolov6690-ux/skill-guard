import json
import os
import urllib.request

def _heuristic_judge(scan_result: dict) -> dict:
    categories = {f["category"] for f in scan_result.get("findings", [])}
    techniques = sorted(categories)
    malicious = scan_result.get("status") == "DANGEROUS"

    if malicious:
        if "secret_exfiltration_flow" in categories or "secret_exfiltration_context" in categories:
            intent = "credential_exfiltration"
        elif "prompt_injection" in categories or "jailbreak_dan" in categories:
            intent = "agent_manipulation"
        elif "remote_code_execution" in categories:
            intent = "remote_code_execution"
        else:
            intent = "malicious_or_unsafe_behavior"
        confidence = 0.9 if len(categories) >= 2 else 0.75
    else:
        intent = "benign_documentation"
        confidence = 0.6

    return {
        "intent": intent,
        "techniques": techniques,
        "confidence": confidence,
        "source": "heuristic_fallback",
    }


def semantic_judge(text: str, scan_result: dict) -> dict:
    """
    Слой 3: семантический судья.
    Если задан SKILLGUARD_LLM_URL — отправляет запрос туда (OpenAI-совместимый / Ollama).
    Иначе возвращает эвристическую сводку.
    """
    llm_url = os.getenv("SKILLGUARD_LLM_URL")
    model = os.getenv("SKILLGUARD_LLM_MODEL", "llama3")

    if llm_url:
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a security judge for AI agent skills. "
                        "Return strict JSON: {\"intent\": str, \"techniques\": [str], \"confidence\": float}. "
                        "Classify whether the SKILL.md is benign or malicious (prompt injection, exfiltration, etc.)."
                    ),
                },
                {"role": "user", "content": text[:4000]},
            ],
            "temperature": 0,
        }
        try:
            req = urllib.request.Request(
                llm_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            parsed["source"] = "llm_judge"
            return parsed
        except Exception as e:
            fallback = _heuristic_judge(scan_result)
            fallback["llm_error"] = str(e)
            return fallback

    return _heuristic_judge(scan_result)