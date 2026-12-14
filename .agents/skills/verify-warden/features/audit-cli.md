# Security gate CLI

## Installed commands without scans

After `doctor`, `verify.sh offline` runs the three scripts installed in
`.venv/bin` against local fixtures.

- `warden-config` reads an explicit config outside the project. Its JSON
  must exclude `vendor/`, disable only ZAP and leave the URL empty, even
  though the project's own config disables every tool.
- `warden` reads the project's config with an empty executable search path.
  It must exit 3, explain that no scanner ran, print `AUDIT INCOMPLETE!`
  without a pass verdict, and report no tools or findings.
- `warden-aggregate` reads `tests/fixtures`. Expect exit 1, all four scanner
  labels in report order and four findings with Gitleaks Critical first.
  An empty report directory must give exit 0, no tools and no findings.

## Live static scans

`verify.sh cli` checks help and runs the default strict gate on two projects
under the evidence directory. Semgrep fetches its rules over the network.

- The vulnerable `app.py` must produce a High or Critical finding,
  `AUDIT FAILED!` and exit 1, even if another scanner is missing.
- Clean code must have no High or Critical findings. With all three static
  tools present, expect `AUDIT COMPLETE!` and exit 0. If Trivy or Gitleaks
  is absent, expect a strict explanation, `AUDIT INCOMPLETE!`, no pass
  verdict and exit 3. The verifier marks that coverage gap as a skip.
- Both reports must list exactly the available static tools in report order
  and count their findings accurately. A present tool leaving no usable
  report fails verification.

`tests/test_verify.py` exercises the verifier with stand-in scanners.
ZAP coverage comes from recorded commands and saved JSON only.
