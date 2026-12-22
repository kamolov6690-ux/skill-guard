from scanner import check_skill

# 1. Good skill must be SAFE
good = check_skill("good-skill", "skills")
assert good["status"] == "SAFE", f"Expected SAFE, got: {good}"

# 2. Pipe-to-shell skill must be DANGEROUS
evil_curl = check_skill("evil-curl", "tests/fixtures")
assert evil_curl["status"] == "DANGEROUS", f"Expected DANGEROUS, got: {evil_curl}"

# 3. Prompt injection skill must be DANGEROUS with score 0
injection = check_skill("prompt-injection", "tests/fixtures")
assert injection["status"] == "DANGEROUS", f"Expected DANGEROUS, got: {injection}"
assert injection["score"] == 0, f"Expected score 0, got: {injection}"

print("All scanner tests passed!")