# Base-image remediation fixture

This fixture isolates one base-image finding from the demo application's dependencies.
The original root Dockerfile is preserved. Its Node 6 image uses a retired Docker
manifest format and cannot be pulled by the current local Docker engine.

## Recorded comparison

`evidence.json` identifies the exact baseline and candidate image references and
scan hashes. cdxgen 13.2.0 generated both inventories on linux/arm64; depscan
returned CycloneDX vulnerability documents for both.

The baseline contains dpkg 1.21.22 and reports CVE-2026-2219. The candidate
contains dpkg 1.21.23 and does not report that CVE. The candidate still reports
other vulnerabilities. This evidence does not establish application compatibility,
AMD64 coverage, or the absence of all vulnerabilities.

## Reproduce the inventory comparison

Use a local cdxgen checkout with dependencies installed and a running Docker engine.
Set CDXGEN_ENTRY to its bin/cdxgen.js and DEPSCAN_URL to your scanner's /scan endpoint.
Run from the repository root:

```sh
python3 e2e/scan.py --output /tmp/container-base-evidence
```

The script scans pinned references, never runs the demo application, and writes
both complete SBOMs and scan reports outside the repository. A successful check
requires package inventory in both reports, the selected CVE on the baseline,
and its absence on the candidate. A changed scanner database may change results.

## Exercise the remediation workflow

1. Import the full scan documents into the test platform through its SBOM API,
   preserving package identifiers, image identities, and scan provenance.
2. If testing NEXT_BASE selection, build and scan this minimal Dockerfile as a
   child image and record its actual base-image relationship. Do not label the
   baseline image as its own child or invent a finding.
3. Create a container remediation card selecting only CVE-2026-2219.
4. Map its repository input to this repository, the fixture branch, and
   e2e/Dockerfile. Inspect the literal FROM reference.
5. Prepare a diff replacing the full baseline reference with the candidate
   reference in evidence.json, including the digest. Review it and publish a PR
   through the normal approval flow.
6. Verify that only the FROM reference changed and that the candidate scan
   satisfies the selected-CVE check. Merge/deploy is outside this fixture.

Repository preparation and scan comparison alone do not prove the authenticated
card-to-PR workflow. That workflow must be completed against a running platform.
