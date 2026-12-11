#!/usr/bin/env python3
"""Reproduce the pinned, ARM64 base-image comparison without running containers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import urllib.parse


def verify(evidence, output):
    for role, expected in (("baseline", True), ("candidate", False)):
        report = json.loads((output / f"{role}.vdr.json").read_text())
        packages = [c for c in report.get("components", [])
                    if c.get("name") == evidence["package"]
                    and c.get("purl", "").startswith("pkg:deb/")]
        if len(packages) != 1 or packages[0].get("purl") != evidence[role]["package_purl"]:
            raise ValueError(f"{role}: missing or unexpected package inventory/platform")
        if "vulnerabilities" not in report:
            raise ValueError(f"{role}: scanner returned no vulnerability section")
        found = any(v.get("id") == evidence["cve"] for v in report["vulnerabilities"])
        if found != expected:
            raise ValueError(f"{role}: selected-CVE expectation changed; review the new report")
        print(f"{role}: {packages[0]['purl']}; selected CVE present={found}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    evidence = json.loads(Path(__file__).with_name("evidence.json").read_text())
    args.output.mkdir(parents=True, exist_ok=True)
    if not args.verify_only:
        entry = Path(os.environ["CDXGEN_ENTRY"]).resolve(strict=True)
        endpoint = os.environ["DEPSCAN_URL"]
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("DEPSCAN_URL must be an HTTP(S) scanner endpoint")
        arch = subprocess.check_output(
            ["docker", "info", "--format", "{{.Architecture}}"], text=True).strip()
        if arch not in {"aarch64", "arm64"}:
            raise ValueError("Recorded fixture requires an ARM64 Docker engine")
        query = urllib.parse.parse_qsl(parsed.query)
        query.append(("type", "docker"))
        endpoint = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))
        for role in ("baseline", "candidate"):
            sbom = (args.output / f"{role}.bom.json").resolve()
            report = (args.output / f"{role}.vdr.json").resolve()
            subprocess.run(["node", str(entry), "-t", "docker", "-o", str(sbom),
                            evidence[role]["image"]], check=True, timeout=600)
            document = json.loads(sbom.read_text())
            if not document.get("components"):
                raise ValueError(f"{role}: cdxgen produced an empty inventory")
            subprocess.run(["curl", "--fail-with-body", "--max-time", "180", "-sS",
                            "-F", f"file=@{sbom};type=application/json", endpoint,
                            "-o", str(report)], check=True, timeout=190)
    verify(evidence, args.output)


if __name__ == "__main__":
    main()
