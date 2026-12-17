# ASVS Triage Tool

A fast, **keyword-based first-pass triage** aid that maps a source tree against the
[OWASP Application Security Verification Standard (ASVS) 5.0](https://github.com/OWASP/ASVS).
It greps the code for patterns associated with each ASVS requirement area and
produces an HTML report plus a machine-readable JSON file.

> **This is not a verified audit.** It reports whether *evidence of a relevant
> control* exists — not whether the control is implemented correctly. Every row
> needs manual confirmation against the official standard. Use it as a checklist
> and a starting point, not as a compliance result.

## What it does

- Loads ASVS 5.0 requirements from the official CSV (bundled, or pass `--csv`).
- Indexes the source tree once and searches it with a small table of rules, one
  per ASVS area (injection, auth, crypto, TLS, headers, config, logging, …).
- Reports each requirement with a status and a confidence level.
- Collects **risk indicators** (dangerous patterns such as `eval(`, `md5` on
  passwords, `rejectUnauthorized:false`, hardcoded secrets) once per area — as
  facts about the codebase, not as per-requirement verdicts.
- Emits an HTML report and a JSON file for CI or further processing.

### Statuses (deliberately not "Pass"/"Fail")

| Status | Meaning |
|---|---|
| 🔎 Evidence Found (verify) | A relevant control pattern is present. Confirm it is correct and applied everywhere it should be. |
| ▢ No Evidence | No relevant pattern matched. May be a real gap, or simply not applicable. |
| 📝 Manual Review | No automated rule covers this requirement. |
| ⚠️ Risk Indicator | A dangerous pattern was found (listed in its own section). Inspect first. |

Each automated row also carries a **confidence** (High / Medium / Low) reflecting
how reliably the keyword indicates the control is really present.

## Usage

### Prerequisites
- Python 3.7+ (standard library only — no dependencies)
- The ASVS CSV in the working directory, or pass `--csv <path>`

### Run
```
python asvs_assessment_tool.py <source_dir> [options]
```

Options:
- `--output FILE`   HTML report path (default `asvs_report.html`)
- `--json FILE`     JSON output path (default: alongside `--output`)
- `--csv FILE`      ASVS CSV file (default: bundled 5.0.0 CSV)
- `--project NAME`  Project name for the report (default: source dir name)

Example:
```
python asvs_assessment_tool.py ./myapp --project "My App" --output myapp.html
```

### Languages scanned
`.js .jsx .ts .tsx .mjs .cjs .py .rb .php .java .kt .kts .smali .cs .go .swift
.scala .rs .c .cc .cpp .m .mm` plus config files (`.json .yml .yaml .xml .toml
.ini .conf .cfg .properties .gradle .env .plist`). Common vendor/build dirs
(`node_modules`, `vendor`, `dist`, `.git`, …) are skipped.

## Limitations

This tool does keyword/regex matching, not data-flow or semantic analysis.
Finding `helmet` does not mean headers are configured correctly; not finding a
pattern does not mean a control is missing. It cannot verify business logic,
access control coverage, or configuration correctness. Treat every "Evidence
Found" as "maybe" and every "Risk Indicator" as "look here first", and always
verify against [OWASP/ASVS](https://github.com/OWASP/ASVS).

## License
MIT. See [LICENSE](LICENSE).

## Credits
ASVS requirements © the OWASP ASVS project. Original tool by BlackkHawkk;
reframed as a triage aid with per-requirement evidence, confidence levels,
separated risk indicators, broader language support and JSON output.
