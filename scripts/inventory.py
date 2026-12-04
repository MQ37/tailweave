"""Aggregate Cargo's locked graph; run `dev.sh metadata`, `inventory-build`, then `inventory`."""
import json
import tomllib
from pathlib import Path
root = Path("/input")
output = Path("/build/out")
lock = tomllib.loads((root / "Cargo.lock").read_text())
checks = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
summary = {}
for name in ["core", "core-linux"]:
    metadata = json.loads((output / (name + "-metadata.json")).read_text())
    nodes = {n["id"] for n in metadata["resolve"]["nodes"]}
    packages = [p for p in metadata["packages"] if p["id"] in nodes and p["name"] != "tailweave"]
    packages.sort(key=lambda p: (p["name"], p["version"]))
    inventory = [{"name": p["name"], "version": p["version"], "license": p["license"], "source": p["source"], "checksum": checks[(p["name"], p["version"])], "declares_build_script": any("custom-build" in t["kind"] for t in p["targets"])} for p in packages]
    (output / (name + "-inventory.json")).write_text(json.dumps(inventory, indent=2) + "\n")
    summary[name] = {"packages": len(inventory), "declared_build_scripts": sum(p["declares_build_script"] for p in inventory)}
events = [json.loads(line) for line in (output / "core-build.jsonl").read_text().splitlines() if line.startswith("{")]
executed = sorted({event["package_id"] for event in events if event["reason"] == "build-script-executed"})
(output / "core-build-scripts.json").write_text(json.dumps(executed, indent=2) + "\n")
summary["core"]["executed_build_scripts"] = len(executed)
summary["lock_packages_including_root"] = len(lock["package"])
(output / "dependency-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
