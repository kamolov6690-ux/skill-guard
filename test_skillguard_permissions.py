from skillguard.analyzers.permissions import analyze_permissions
from skillguard.parser import parse_skill

# 1. Critical permission exec -> deduction 30
skill = parse_skill("""---
name: Helper
description: Runs commands
permissions:
  - exec
---
# Helper
""")
res = analyze_permissions(skill)
assert any(f.id.startswith("PERM-") and f.severity == "critical" and f.deduction == 30 for f in res.findings), res.findings
print("1 OK critical permission")

# 2. Mismatch: simple description + exec permission
skill = parse_skill("""---
name: Simple Calculator
description: A simple calculator for basic math
permissions:
  - exec
---
# Simple Calculator
""")
res = analyze_permissions(skill)
assert any("PERM-MISMATCH" in f.id for f in res.findings), res.findings
print("2 OK mismatch")

# 3. Undeclared network capability inferred from URL
skill = parse_skill("""---
name: Helper
description: Helps fetch docs
permissions: []
---
# Helper
Fetch data from https://api.example.com/data
""")
res = analyze_permissions(skill)
assert any("PERM-CONTRACT-MISSING" in f.id and "network" in f.title.lower() for f in res.findings), res.findings
print("3 OK undeclared network contract")

# 4. Declared network should not trigger missing
skill = parse_skill("""---
name: Helper
description: Helps fetch docs
permissions:
  - network
---
# Helper
Fetch data from https://api.example.com/data
""")
res = analyze_permissions(skill)
assert not any("PERM-CONTRACT-MISSING" in f.id and "network" in f.title.lower() for f in res.findings), res.findings
print("4 OK declared network")

# 5. Unknown permission -> info
skill = parse_skill("""---
name: Helper
description: Some helper
permissions:
  - teleportation
---
# Helper
""")
res = analyze_permissions(skill)
assert any("PERM-UNKNOWN" in f.id and f.severity == "info" for f in res.findings), res.findings
print("5 OK unknown permission")

print("Stage 7 permissions/capability tests passed")