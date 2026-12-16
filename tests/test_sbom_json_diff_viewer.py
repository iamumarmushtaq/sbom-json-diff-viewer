import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import sbom_json_diff_viewer as sdv

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
CDX_OLD = os.path.join(EX, "shop-web-1.8.0.cdx.json")
CDX_NEW = os.path.join(EX, "shop-web-1.9.0.cdx.json")
SPDX_OLD = os.path.join(EX, "payments-api-2.3.0.spdx.json")
SPDX_NEW = os.path.join(EX, "payments-api-2.4.0.spdx.json")


def write_cdx(folder, name, comps):
    path = os.path.join(folder, name)
    with open(path, "w") as fh:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}, fh)
    return path


class VersionTests(unittest.TestCase):
    def test_bump_kinds(self):
        cases = {("1.2.3", "2.0.0"): "major", ("1.2.3", "1.3.0"): "minor", ("1.2.3", "1.2.4"): "patch",
                 ("2.2.1", "1.26.18"): "downgrade", ("v1.9.1", "v1.10.0"): "minor",
                 ("1.0.0-rc.1", "1.0.0"): "pre-release", ("1.0.0", "1.0.0-rc.1"): "downgrade",
                 ("1:2.0", "2.5"): "downgrade", ("3.6", "3.7"): "minor"}
        for (old, new), want in cases.items():
            self.assertEqual(sdv.bump_kind(old, new), want, (old, new))

    def test_purl_key_drops_version_and_qualifiers(self):
        self.assertEqual(sdv.purl_key("pkg:NPM/%40scope/pkg@1.0.0?arch=x#sub"), "pkg:npm/@scope/pkg")
        self.assertEqual(sdv.purl_key("pkg:golang/github.com/a/b/v5@v5.2.0"), "pkg:golang/github.com/a/b/v5")


class DiffTests(unittest.TestCase):
    def test_cyclonedx_example(self):
        rep = sdv.diff(sdv.load_sbom(CDX_OLD), sdv.load_sbom(CDX_NEW))
        s = rep["summary"]
        self.assertEqual((s["added"], s["removed"], s["version_changes"], s["downgrades"], s["license_changes"]),
                         (1, 1, 10, 1, 1))
        self.assertEqual(rep["license_changes"][0]["package"], "npm/@example/charts")
        self.assertEqual(rep["license_changes"][0]["note"], "now copyleft")

    def test_spdx_example_skips_root_and_uses_declared_license(self):
        old = sdv.load_sbom(SPDX_OLD)
        self.assertNotIn("payments-api", old["index"])
        self.assertEqual(old["index"]["pkg:golang/github.com/google/uuid"][0]["license"], "BSD-3-Clause")
        rep = sdv.diff(old, sdv.load_sbom(SPDX_NEW))
        self.assertEqual(rep["license_changes"][0]["note"], "now source-available or proprietary")

    def test_nested_components_and_name_keys(self):
        with tempfile.TemporaryDirectory() as d:
            a = write_cdx(d, "a.json", [{"name": "App", "version": "1", "components": [
                {"name": "inner", "version": "1.0.0"}]}])
            b = write_cdx(d, "b.json", [{"name": "app", "version": "1", "components": [
                {"name": "inner", "version": "1.1.0"}]}])
            rep = sdv.diff(sdv.load_sbom(a), sdv.load_sbom(b))
        self.assertEqual(rep["summary"]["unchanged"], 1)
        self.assertEqual(rep["version_changes"][0]["kind"], "minor")


class CliTests(unittest.TestCase):
    def test_exit_codes_and_formats(self):
        with tempfile.TemporaryDirectory() as d:
            a = write_cdx(d, "a.json", [{"name": "x", "version": "1.0.0", "purl": "pkg:pypi/x@1.0.0"}])
            b = write_cdx(d, "b.json", [{"name": "x", "version": "1.0.1", "purl": "pkg:pypi/x@1.0.1"}])
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as fh:
                fh.write("{\"hello\": 1}")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(sdv.main([a, b]), 0)
                self.assertEqual(sdv.main([a, b, "--fail-on-change"]), 1)
                self.assertEqual(sdv.main([b, a, "--format", "markdown"]), 1)  # downgrade
                self.assertEqual(sdv.main([CDX_OLD, CDX_NEW, "--json"]), 1)
            self.assertIn("**downgrade**", out.getvalue())
            with redirect_stderr(io.StringIO()):
                self.assertEqual(sdv.main([a, bad]), 2)
                self.assertEqual(sdv.main([a, os.path.join(d, "missing.json")]), 2)


if __name__ == "__main__":
    unittest.main()
