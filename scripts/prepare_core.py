"""Reconstruct pinned Vload dependencies in a new private local workspace.

No router access, installation, publication or credential persistence.
Existing dependency folders are refused to avoid changing other work.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--cache-root", type=Path, help="optional local Git repositories")
args = parser.parse_args()
lock = json.loads((root / "core/source-lock.json").read_text(encoding="utf-8"))
work = root / ".work"
work.mkdir(exist_ok=True)
for name in lock["modules"]:
    if (work / name).exists():
        raise SystemExit(f"Refusing existing {name}; use the recorded prepared source or a fresh project copy.")
evidence = {}
for name, spec in lock["modules"].items():
    target = work / name
    source = args.cache_root / name if args.cache_root else spec["url"]
    subprocess.run(["git", "clone", "--no-hardlinks", "--no-checkout", str(source), str(target)], check=True)
    subprocess.run(["git", "-C", str(target), "checkout", "--detach", spec["commit"]], check=True)
    for entry in spec["patches"]:
        patch = root / "core/patches" / entry["file"]
        if hashlib.sha256(patch.read_bytes()).hexdigest() != entry["sha256"]:
            raise SystemExit(f"Patch checksum mismatch: {patch.name}")
        subprocess.run(["git", "-C", str(target), "apply", "--check", str(patch)], check=True)
        subprocess.run(["git", "-C", str(target), "apply", str(patch)], check=True)
    # Private disposable reconstruction: stage to identify exact effective source.
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    tree = subprocess.check_output(["git", "-C", str(target), "write-tree"], text=True).strip()
    evidence[name] = {"base": spec["commit"], "patched_tree_before_module_replacements": tree}
box = work / "sing-box"
for module, directory in {
    "github.com/sagernet/sing-mux": "sing-mux",
    "github.com/sagernet/sing": "sing-runtime",
    "github.com/sagernet/sing-vmess": "sing-vmess",
    "github.com/hashicorp/yamux": "yamux",
}.items():
    subprocess.run(["go", "mod", "edit", f"-replace={module}=../{directory}"], cwd=box, check=True)
(root / "validation").mkdir(exist_ok=True)
(root / "validation/source-reconstruction.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
print("Pinned core reconstructed. No binary installed.")
