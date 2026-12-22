"""Attach a reviewed generic MR6110 SPK to an existing GitHub release.

Repository visibility follows the owner's current instruction; this helper
records it and never changes it. Only reviewed generic --device-tls images
pass the audit gates below; personalized images are never published.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import requests

REPO = "alaaabd90/vload-netgear"
API = "https://api.github.com/repos/" + REPO

def require(condition, reason):
    if not condition:
        raise SystemExit(reason)

def publish(folder, version):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Use a numeric version")
    image = folder / f"vload-netgear-MR6110-1S4MES-{version}.secc.spk"
    def report(name):
        return json.loads((folder / (name + ".json")).read_text(encoding="utf-8"))
    audit = report("integration-audit")
    headers = report("container-audit")
    manifest = report("manifest")
    with image.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require(audit.get("device_tls_no_user_state") is True and audit["service_verified"]
            and audit["boot_enable_link"] and audit["ubi_volume_table_unchanged"]
            and audit.get("reviewed_generic_sha256") == digest, "Missing generic image approval")
    require(headers["all_pass"] and len(headers["checks"]) >= 25
            and headers["sha256"] == digest == manifest["sha256"]
            and manifest["artifact"] == image.name and manifest["bytes"] == image.stat().st_size
            and not report("tree-verification")["different_entries"]
            and report("packaged-ui-smoke")["passed"], "Package audit failed")
    auth = subprocess.run(["git", "credential", "fill"], text=True, capture_output=True,
                          input="protocol=https\nhost=github.com\n\n", check=True)
    secret = dict(l.split("=",1) for l in auth.stdout.splitlines() if "=" in l)["password"]
    h = {"Authorization": "Bearer " + secret, "Accept": "application/vnd.github+json"}
    def read(path):
        r = requests.get(API + path, headers=h, timeout=30, allow_redirects=False)
        require(r.status_code == 200, "Private repo or release unavailable")
        return r.json()
    visibility_before = read("")["private"]
    rel = read("/releases/tags/v" + version)
    require(rel["tag_name"] == "v" + version, "Release mismatch")
    asset = next((a for a in rel["assets"] if a["name"] == image.name), None)
    if not asset:
        target = f"https://uploads.github.com/repos/{REPO}/releases/{rel['id']}/assets"
        with image.open("rb") as data:
            result = requests.post(target, params={"name": image.name}, data=data,
                headers={**h, "Content-Type":"application/octet-stream"},
                allow_redirects=False, timeout=600)
        require(result.status_code == 201, "Upload failed")
        asset = result.json()
    require(asset["digest"] == "sha256:" + digest, "Conflicting release asset. Never overwrite.")
    with requests.get(API + "/releases/assets/" + str(asset["id"]),
            headers={**h, "Accept":"application/octet-stream"}, stream=True, timeout=180) as r:
        require(r.status_code == 200, "Download failed")
        check = hashlib.sha256()
        for block in r.iter_content(262144):
            check.update(block)
        require(check.hexdigest() == digest, "Download mismatch")
    require(read("")["private"] == visibility_before, "Repository visibility changed during publication")
    print(image.name, digest, "verified")

if __name__ == "__main__":
    try:
        publish(Path(sys.argv[1]), sys.argv[2])
    except Exception as exc:
        sys.exit("Release verification failed (" + type(exc).__name__ + ")")
