# Content Credential Gate for Research Media

English | [简体中文](README.md)

[![CI](https://github.com/MikeJack302/content-credential-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/MikeJack302/content-credential-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

A release gate for paper figures, experimental photographs, composites, and AI-generated research media. It consumes an official `c2patool` JSON validation report, applies lab-specific rules for signatures, AI disclosure, ingredients, and provenance, and detects risky semantic drift between revisions.

> This tool **does not perform cryptographic verification** and does not replace a C2PA SDK. Verify the asset with the official `c2patool` first; this project only applies organizational policy to that report. A crJSON document is a derived report and is not independently verifiable either.

## Why a research team may need it

- Confirm that provenance and validated bindings survive repeated edits to publication figures.
- Require a `digitalSourceType` disclosure before publishing AI-generated or AI-composited media.
- Apply one machine-readable policy to journal figures, lab websites, and dataset previews.
- Save semantic baselines and detect changes to signers, actions, ingredients, assertions, or hard bindings.
- Block non-compliant media in CI with stable exit codes.

## Data flow

```text
Research asset -> official c2patool validation -> JSON report -> policy audit -> PASS / FAIL
                                                           |
                                                           +-> semantic snapshot -> drift check
```

## Quick start

Python 3.10+ is required. The installed runtime uses only the standard library.

```powershell
git clone https://github.com/MikeJack302/content-credential-gate.git
cd content-credential-gate
python -m pip install .

# 1. Validate the asset with the official tool
c2patool figure-3.png | Out-File -Encoding utf8 report.json

# 2. Apply the lab release policy
credential-gate audit report.json --policy examples/policy.json

# 3. Save a semantic baseline for the approved revision
credential-gate snapshot report.json -o snapshot.json

# 4. Check the next revision for credential drift
credential-gate diff snapshot.json report-next.json
```

Run the bundled examples:

```powershell
credential-gate audit examples/report_good.json --policy examples/policy.json
credential-gate audit examples/report_bad.json --policy examples/policy.json
```

You can also run directly from a clone:

```powershell
$env:PYTHONPATH = "src"
python -m content_credential_gate audit examples/report_good.json --policy examples/policy.json
```

WSL2 / Linux:

```bash
PYTHONPATH=src python3 -m content_credential_gate audit \
  examples/report_good.json --policy examples/policy.json
```

## Policy controls

See [`examples/policy.json`](examples/policy.json) for a strict lab policy.

| Rule | Purpose |
|---|---|
| `require_valid_state` | Require `Valid` from the official validator |
| `require_no_validation_failures` | Reject failures from the active manifest or ingredients |
| `require_signature_validation` | Require `claimSignature.validated` |
| `require_timestamp_validation` | Require a validated timestamp |
| `require_trusted_signer` | Require the configured trust store to accept the signer |
| `require_hard_binding` | Require a successful data, BMFF, boxes, or collection binding |
| `require_initial_action` | Require an allowed initial `c2pa.created` / `c2pa.opened` action |
| `require_ai_disclosure` | Require an AI-generated or AI-composited source type |
| `allowed_*` | Restrict formats, algorithms, issuers, generators, and AI source types |
| `required_assertions` | Require an experiment ID or another lab assertion |
| `forbid_redactions` | Reject credential redactions before release |
| `max_ingredients` | Cap the ingredient count |
| `require_known_ingredient_provenance` | Require each ingredient to reference provenance |

An empty allowlist means unrestricted. Generator, issuer, and other string allowlists support exact or prefix matches.

## Drift detection

`snapshot` stores only policy-relevant semantic fields, not the complete credential. `diff` treats these changes as errors and exits with code 2:

- a validated hard binding disappears;
- an AI source disclosure is removed;
- a new C2PA validation failure appears;
- a new redaction appears.

Changes to the signer, generator, action history, ingredients, assertions, or media format are warnings for human review and do not block by themselves.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Policy passed, or no breaking drift was found |
| `2` | Policy failed, or breaking drift was found |
| `3` | Missing, invalid, or unsupported JSON input |

Use `--format json` to integrate the result with CI, a lab information system, or an archive workflow.

## Security boundary

- Feed this tool reports produced by a trusted, freshly executed official C2PA validation workflow.
- Field presence is not proof; the gate relies on success and failure entries in `validation_results`.
- Signer trust depends on the trust anchors configured for `c2patool`.
- Content Credentials describe provenance and editing history. They do not prove a scientific conclusion and do not replace raw data, lab records, or research-integrity review.

## Test

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

CI covers Windows and Ubuntu on Python 3.10 and 3.13.

## Specification references

- [C2PA Technical Specification 2.4](https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html)
- [C2PA Implementation Guidance 2.4](https://spec.c2pa.org/specifications/specifications/2.4/guidance/Guidance.html)
- [Official c2pa-rs / c2patool](https://github.com/contentauth/c2pa-rs)
- [c2patool usage documentation](https://github.com/contentauth/c2pa-rs/blob/main/cli/docs/usage.md)

## License

MIT
