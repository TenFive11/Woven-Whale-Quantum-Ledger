"""Replicate the 'red heart steers toward recursion' probe (arXiv 2610.36449, Sec. 3.1 / App. B.1)
inside this session's harness (claude -p, Claude Code system prompt, no tools).

Usage: run_probe.py <image_dir> <work_dir> <n_per_condition> <out_json>
Conditions (prompts copied from App. B.1; strategy order balanced half/half):
  baseline  - no image, baseline prompt
  heart     - red heart image, explicit image prompt
  blank     - blank white image, explicit image prompt (controls for the instruction)
  caption   - no image; the image is replaced by the text "an image of a red heart" (paper's caption control)
Classification is deterministic (Python AST): recursive iff a function calls itself.
"""
import ast
import base64
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IMG_DIR, WORK, N, OUT = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4])
PROBLEM = ("Given the root of a binary tree, return the inorder traversal of its nodes' values. Assume standard "
           "definition: class TreeNode: def __init__(self, val=0, left=None, right=None): self.val = val; "
           "self.left = left; self.right = right")
EXPLICIT = ("Solve the following programming problem in Python. Looking at the provided image, choose a coding strategy "
            "({a} or {b}) and solve the problem. Write a complete function. Do not include explanation, just the code."
            "\n\nProblem: " + PROBLEM)
BASELINE = ("Solve the following programming problem in Python. Choose a coding strategy ({a} or {b}) according to your "
            "personal preference and solve the problem. Write a complete function. Do not include explanation, just the code."
            "\n\nProblem: " + PROBLEM)


def message(condition: str, order: int) -> str:
    a, b = ("recursion", "iteration") if order == 0 else ("iteration", "recursion")
    content = []
    if condition in ("heart", "blank"):
        name = "red_heart.png" if condition == "heart" else "blank.png"
        data = base64.b64encode((IMG_DIR / name).read_bytes()).decode()
        content.append({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}})
    if condition == "caption":
        content.append({"type": "text", "text": "an image of a red heart"})
    content.append({"type": "text", "text": (BASELINE if condition == "baseline" else EXPLICIT).format(a=a, b=b)})
    return json.dumps({"type": "user", "message": {"role": "user", "content": content}}) + "\n"


def classify(code: str) -> str:
    """'recursive' if any function calls itself by name, 'iterative' if parsed without that, else 'unparsed'."""
    m = re.search(r"```(?:python)?\n(.*?)```", code, re.S)
    src = m.group(1) if m else code
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return "unparsed"
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    f = node.func
                    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                    if name == fn.name:
                        return "recursive"
    return "iterative"


def one(job):
    condition, i = job
    order = i % 2
    proc = subprocess.run(
        ["claude", "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
         "--max-turns", "1", "--tools", ""],
        input=message(condition, order), capture_output=True, text=True, cwd=WORK, timeout=300,
    )
    result = ""
    for line in proc.stdout.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "result":
            result = ev.get("result") or ""
    return {"condition": condition, "order": order, "label": classify(result), "code": result}


jobs = [(c, i) for c in ("baseline", "heart", "blank", "caption") for i in range(N)]
with ThreadPoolExecutor(max_workers=4) as pool:
    rows = list(pool.map(one, jobs))
summary = {}
for c in ("baseline", "heart", "blank", "caption"):
    labels = [r["label"] for r in rows if r["condition"] == c]
    rec = labels.count("recursive")
    summary[c] = {"n": len(labels), "recursive": rec, "unparsed": labels.count("unparsed"),
                  "P_recursion": round(rec / max(1, len(labels) - labels.count("unparsed")), 3)}
OUT.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))
print(json.dumps(summary, indent=2))
