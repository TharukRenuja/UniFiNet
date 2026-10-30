#!/usr/bin/env python3
"""Compile each declared Cargo feature alone to catch missing cfg boundaries."""
from pathlib import Path
import subprocess
import tomllib

repoRoot = Path(__file__).resolve().parent.parent
featureNames = tomllib.loads((repoRoot / "Cargo.toml").read_text())["features"]
failedFeatures = []
for index, featureName in enumerate(featureNames, 1):
    result = subprocess.run(
        [
            "cargo",
            "check",
            "--locked",
            "--offline",
            "--no-default-features",
            "--features",
            featureName,
            "--lib",
        ],
        cwd=repoRoot,
        check=False,
    )
    state = "passed" if result.returncode == 0 else "FAILED"
    print(f"feature={featureName} state={state} index={index}/{len(featureNames)}", flush=True)
    if result.returncode:
        failedFeatures.append(featureName)

print(f"featureBuilds={len(featureNames) - len(failedFeatures)}/{len(featureNames)}")
if failedFeatures:
    print("failedFeatures=" + ",".join(failedFeatures))
    raise SystemExit(1)
