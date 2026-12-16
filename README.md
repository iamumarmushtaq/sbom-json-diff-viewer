# sbom-json-diff-viewer

[![CI](https://github.com/iamumarmushtaq/sbom-json-diff-viewer/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/sbom-json-diff-viewer/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/sbom-json-diff-viewer/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/sbom-json-diff-viewer) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Diff two CycloneDX or SPDX JSON SBOMs and see what was added, removed, bumped, downgraded or relicensed.**

Takes the SBOM from your last release and the one from this build and tells you what actually changed in your dependencies. Packages are matched by their package URL without the version, or by name when there is no purl, so a version bump shows up as one change instead of a removal plus an addition. Version changes are labelled major, minor, patch or downgrade with a forgiving version compare, and license changes are called out, especially a switch to copyleft or source-available terms. Markdown output drops straight into a pull request comment.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 sbom_json_diff_viewer.py examples/shop-web-1.8.0.cdx.json examples/shop-web-1.9.0.cdx.json
```

More ways to use it:

```bash
python3 sbom_json_diff_viewer.py old.cdx.json new.cdx.json                      # readable report
python3 sbom_json_diff_viewer.py old.spdx.json new.spdx.json --format markdown  # table for a PR comment
python3 sbom_json_diff_viewer.py old.json new.json --json                       # machine-readable
python3 sbom_json_diff_viewer.py old.json new.json --fail-on-change             # CI gate on any change
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/sbom-json-diff-viewer` and run `sbom-json-diff-viewer`.

## Sample output

```console
$ python3 sbom_json_diff_viewer.py examples/shop-web-1.8.0.cdx.json examples/shop-web-1.9.0.cdx.json
old: examples/shop-web-1.8.0.cdx.json  (CycloneDX 1.5, 15 components)
new: examples/shop-web-1.9.0.cdx.json  (CycloneDX 1.5, 15 components)

Summary: 1 added, 1 removed, 10 version changes (2 major, 4 minor, 3 patch, 1 downgrade), 1 license change, 4 unchanged

Added (1)
  + pypi/uvicorn         0.30.1                BSD-3-Clause

Removed (1)
  - pypi/gunicorn        21.2.0                MIT

Version changes (10)
  ~ frontend-bundle      1.0.0 -> 1.1.0        minor
  ~ internal-sso-plugin  1.2.0 -> 1.2.1        patch
  ~ npm/@example/charts  1.4.0 -> 2.0.0-rc.1   major
  ~ npm/lodash           4.17.20 -> 4.17.21    patch
  ~ pypi/certifi         2024.2.2 -> 2024.7.4  minor
  ~ pypi/django          4.2.11 -> 5.0.4       major
  ~ pypi/idna            3.6 -> 3.7            minor
  ~ pypi/jinja2          3.1.3 -> 3.1.4        patch
  ~ pypi/requests        2.31.0 -> 2.32.3      minor
  ~ pypi/urllib3         2.2.1 -> 1.26.18      DOWNGRADE

License changes (1)
  ! npm/@example/charts  MIT -> AGPL-3.0-only  now copyleft
```

```console
$ python3 sbom_json_diff_viewer.py examples/payments-api-2.3.0.spdx.json examples/payments-api-2.4.0.spdx.json --format markdown
### SBOM changes

`examples/payments-api-2.3.0.spdx.json` -> `examples/payments-api-2.4.0.spdx.json`: 1 added, 1 removed, 5 version changes (4 minor, 1 patch), 1 license change, 1 unchanged

| Change | Package | Old | New | Note |
| :--- | :--- | :--- | :--- | :--- |
| added | `golang/go.uber.org/zap` | | v1.27.0 | MIT |
| removed | `golang/github.com/sirupsen/logrus` | v1.9.3 | | MIT |
| version | `golang/github.com/example/metrics-sdk` | v0.9.4 | v0.10.0 | minor (0.x, may break) |
| version | `golang/github.com/gin-gonic/gin` | v1.9.1 | v1.10.0 | minor |
| version | `golang/github.com/golang-jwt/jwt/v5` | v5.2.0 | v5.2.1 | patch |
| version | `golang/github.com/google/uuid` | v1.5.0 | v1.6.0 | minor |
| version | `golang/golang.org/x/crypto` | v0.17.0 | v0.21.0 | minor (0.x, may break) |
| license | `golang/github.com/example/metrics-sdk` | Apache-2.0 | BUSL-1.1 | **now source-available or proprietary** |
```

## What it compares

- CycloneDX JSON: `components[]` including nested `components`, with `name`, `version`, `purl` and `licenses` (ids, names or expressions)
- SPDX 2.x JSON: `packages[]` with `name`, `versionInfo`, the `purl` external reference and `licenseConcluded`, falling back to `licenseDeclared` when it is `NOASSERTION`; the package the document describes (your own project) is skipped
- Version changes: semver, `v` prefixes, PEP 440-style pre-releases and Debian epochs; downgrades are flagged and 0.x minor bumps are marked as possibly breaking
- License changes, marked when a package becomes copyleft (GPL family, EUPL, OSL...) or source-available/proprietary (BUSL, SSPL, Elastic-2.0...)

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No downgrades or license changes (other changes are only reported) |
| `1` | A downgrade or license change, or any change with `--fail-on-change` |
| `2` | A file could not be read or is not a CycloneDX/SPDX JSON SBOM |

## Scope

Compares two local JSON files and sends nothing anywhere. It does not look up vulnerabilities; pair it with a scanner for that. The `@example` and `github.com/example` packages in the samples are made up for the demo.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
