"""sbom-json-diff-viewer: show what changed between two CycloneDX or SPDX JSON SBOMs: added, removed, bumped, downgraded and relicensed packages."""
from __future__ import annotations

import argparse
import json
import re
import sys
from urllib.parse import unquote

__version__ = "0.1.0"

PRE_RELEASE = re.compile(r"^(a|b|c|rc|alpha|beta|pre|preview|dev|snapshot|m|milestone)", re.I)
COPYLEFT = re.compile(r"\b(A?GPL|LGPL|EUPL|OSL|CPAL|CC-BY-SA)", re.I)
SOURCE_AVAILABLE = re.compile(r"\b(BUSL|SSPL|Elastic-2|Commons-Clause|PolyForm|Proprietary|LicenseRef-)", re.I)
UNKNOWN_LICENSE = {"", "NOASSERTION", "NONE"}


class InputError(ValueError):
    pass


# ---------------------------------------------------------------- loading

def purl_key(purl: str) -> str:
    """pkg:type/namespace/name@version?qualifiers#subpath -> pkg:type/namespace/name (decoded, type lowercased)."""
    base = purl.split("#", 1)[0].split("?", 1)[0]
    if "@" in base.rsplit("/", 1)[-1]:
        base = base[: base.rindex("@")]
    base = unquote(base)
    if base.startswith("pkg:") and "/" in base:
        kind, _, rest = base[4:].partition("/")
        base = f"pkg:{kind.lower()}/{rest}"
    return base


def _cdx_license(comp: dict) -> str:
    parts = []
    for entry in comp.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("expression"):
            parts.append(str(entry["expression"]))
        lic = entry.get("license") or {}
        if lic.get("id") or lic.get("name"):
            parts.append(str(lic.get("id") or lic.get("name")))
    return " OR ".join(sorted(set(parts)))


def _walk_cdx(components: list, out: list[dict]) -> None:
    for comp in components or []:
        if not isinstance(comp, dict):
            continue
        out.append({"name": str(comp.get("name", "")), "version": str(comp.get("version") or ""),
                    "purl": comp.get("purl") or None, "license": _cdx_license(comp)})
        _walk_cdx(comp.get("components") or [], out)


def _spdx_packages(doc: dict) -> list[dict]:
    out = []
    described = set(doc.get("documentDescribes") or [])
    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict) or pkg.get("SPDXID") in described:
            continue  # the root package describes the project itself, not a dependency
        purl = None
        for ref in pkg.get("externalRefs") or []:
            if str(ref.get("referenceType", "")).lower() == "purl":
                purl = ref.get("referenceLocator")
                break
        lic = str(pkg.get("licenseConcluded") or "")
        if lic.upper() in UNKNOWN_LICENSE:
            lic = str(pkg.get("licenseDeclared") or "")
        out.append({"name": str(pkg.get("name", "")), "version": str(pkg.get("versionInfo") or ""),
                    "purl": purl, "license": "" if lic.upper() in UNKNOWN_LICENSE else lic})
    return out


def load_sbom(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: not valid JSON ({exc})") from None
    if not isinstance(doc, dict):
        raise InputError(f"{path}: expected a JSON object")
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        comps: list[dict] = []
        _walk_cdx(doc.get("components") or [], comps)
        fmt = f"CycloneDX {doc.get('specVersion', '?')}"
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-") or "packages" in doc:
        comps = _spdx_packages(doc)
        fmt = str(doc.get("spdxVersion", "SPDX"))
    else:
        raise InputError(f"{path}: not a CycloneDX or SPDX JSON document")
    index: dict[str, list[dict]] = {}
    for c in comps:
        key = purl_key(c["purl"]) if c["purl"] else c["name"].lower()
        if key:
            c["key"] = key
            index.setdefault(key, []).append(c)
    return {"path": path, "format": fmt, "count": len(comps), "index": index}


# ---------------------------------------------------------------- versions

def _tokens(text: str) -> tuple:
    return tuple((0, int(t), "") if t.isdigit() else (1, 0, t.lower()) for t in re.findall(r"\d+|[A-Za-z]+", text))


def version_key(v: str) -> tuple:
    """Sort key that copes with semver, PEP 440-ish, Debian epochs and plain strings."""
    v = v.strip()
    v = v[1:] if v[:1] in "vV" and v[1:2].isdigit() else v
    epoch = 0
    m = re.match(r"^(\d+):(.+)$", v)
    if m:
        epoch, v = int(m.group(1)), m.group(2)
    v = v.split("+", 1)[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return (epoch, (), 0, _tokens(v))
    release = tuple(int(x) for x in m.group(1).split("."))
    release += (0,) * (3 - len(release))
    rest = m.group(2).lstrip(".-_~")
    stage = 1 if not rest else (0 if PRE_RELEASE.match(rest) else 2)
    return (epoch, release, stage, _tokens(rest))


def bump_kind(old: str, new: str) -> str:
    ko, kn = version_key(old), version_key(new)
    if kn < ko:
        return "downgrade"
    ro, rn = ko[1], kn[1]
    if ko[0] != kn[0] or not ro or not rn:
        return "major" if kn != ko else "rebuild"
    for i, name in enumerate(("major", "minor", "patch")):
        if ro[i] != rn[i]:
            return name
    return "pre-release" if kn != ko else "rebuild"


# ---------------------------------------------------------------- diff

def license_note(old: str, new: str) -> str:
    if not new:
        return "license data dropped"
    if SOURCE_AVAILABLE.search(new) and not SOURCE_AVAILABLE.search(old):
        return "now source-available or proprietary"
    if COPYLEFT.search(new) and not COPYLEFT.search(old):
        return "now copyleft"
    return ""


def _label(c: dict) -> str:
    if c.get("purl"):
        return purl_key(c["purl"])[4:]
    return c["name"]


def diff(old: dict, new: dict) -> dict:
    a, b = old["index"], new["index"]
    added, removed, versions, licenses = [], [], [], []
    unchanged = 0
    for key in sorted(set(a) | set(b)):
        olds, news = a.get(key, []), b.get(key, [])
        if not olds:
            added += [{"package": _label(c), "version": c["version"], "license": c["license"]} for c in news]
            continue
        if not news:
            removed += [{"package": _label(c), "version": c["version"], "license": c["license"]} for c in olds]
            continue
        changed = False
        if len(olds) == 1 and len(news) == 1:
            o, n = olds[0], news[0]
            if o["version"] != n["version"]:
                kind = bump_kind(o["version"], n["version"])
                zero = kind == "minor" and version_key(o["version"])[1][:1] == (0,)
                versions.append({"package": _label(n), "old": o["version"], "new": n["version"], "kind": kind,
                                 "note": "0.x, may break" if zero else ""})
                changed = True
        else:
            ov, nv = {c["version"] for c in olds}, {c["version"] for c in news}
            added += [{"package": _label(c), "version": c["version"], "license": c["license"]}
                      for c in news if c["version"] not in ov]
            removed += [{"package": _label(c), "version": c["version"], "license": c["license"]}
                        for c in olds if c["version"] not in nv]
            changed = ov != nv
        ol = " | ".join(sorted({c["license"] for c in olds}))
        nl = " | ".join(sorted({c["license"] for c in news}))
        if ol != nl:
            licenses.append({"package": _label(news[0]), "old": ol, "new": nl, "note": license_note(ol, nl)})
            changed = True
        unchanged += not changed
    kinds = [v["kind"] for v in versions]
    summary = {"added": len(added), "removed": len(removed), "version_changes": len(versions),
               "major": kinds.count("major"), "minor": kinds.count("minor"), "patch": kinds.count("patch"),
               "downgrades": kinds.count("downgrade"), "license_changes": len(licenses), "unchanged": unchanged}
    meta = lambda s: {"path": s["path"], "format": s["format"], "components": s["count"]}  # noqa: E731
    return {"old": meta(old), "new": meta(new), "summary": summary, "added": added, "removed": removed,
            "version_changes": versions, "license_changes": licenses}


def has_changes(rep: dict) -> bool:
    s = rep["summary"]
    return bool(s["added"] or s["removed"] or s["version_changes"] or s["license_changes"])


# ---------------------------------------------------------------- output

def _summary_line(s: dict) -> str:
    kinds = [f"{s[k]} {k}" for k in ("major", "minor", "patch") if s[k]]
    if s["downgrades"]:
        kinds.append(f"{s['downgrades']} downgrade{'s' * (s['downgrades'] > 1)}")
    vc = f"{s['version_changes']} version change{'s' * (s['version_changes'] != 1)}"
    if kinds:
        vc += f" ({', '.join(kinds)})"
    return (f"{s['added']} added, {s['removed']} removed, {vc}, "
            f"{s['license_changes']} license change{'s' * (s['license_changes'] != 1)}, {s['unchanged']} unchanged")


def _lic(text: str) -> str:
    return text or "(no license data)"


def render_text(rep: dict) -> str:
    o, n = rep["old"], rep["new"]
    out = [f"old: {o['path']}  ({o['format']}, {o['components']} components)",
           f"new: {n['path']}  ({n['format']}, {n['components']} components)", "",
           "Summary: " + _summary_line(rep["summary"])]
    rows = ([(e["package"], e["version"], _lic(e["license"]), "") for e in rep["added"]],
            [(e["package"], e["version"], _lic(e["license"]), "") for e in rep["removed"]],
            [(e["package"], f"{e['old'] or '?'} -> {e['new'] or '?'}", e["kind"].upper() if e["kind"] == "downgrade"
              else e["kind"] + (f" ({e['note']})" if e["note"] else ""), "") for e in rep["version_changes"]],
            [(e["package"], f"{_lic(e['old'])} -> {_lic(e['new'])}", e["note"], "")
             for e in rep["license_changes"]])
    every = [r for group in rows for r in group]
    w0 = max([len(r[0]) for r in every] + [10])
    w1 = max([len(r[1]) for r in every] + [8])
    for title, mark, group in zip(("Added", "Removed", "Version changes", "License changes"), "+-~!", rows):
        if group:
            out += ["", f"{title} ({len(group)})"]
            out += [f"  {mark} {r[0]:<{w0}}  {r[1]:<{w1}}  {r[2]}".rstrip() for r in group]
    if not has_changes(rep):
        out += ["", "No differences."]
    return "\n".join(out)


def render_markdown(rep: dict) -> str:
    out = ["### SBOM changes", "", f"`{rep['old']['path']}` -> `{rep['new']['path']}`: " + _summary_line(rep["summary"]), ""]
    if not has_changes(rep):
        return "\n".join(out + ["No differences."])
    out += ["| Change | Package | Old | New | Note |", "| :--- | :--- | :--- | :--- | :--- |"]
    for e in rep["added"]:
        out.append(f"| added | `{e['package']}` | | {e['version']} | {_lic(e['license'])} |")
    for e in rep["removed"]:
        out.append(f"| removed | `{e['package']}` | {e['version']} | | {_lic(e['license'])} |")
    for e in rep["version_changes"]:
        note = "**downgrade**" if e["kind"] == "downgrade" else e["kind"] + (f" ({e['note']})" if e["note"] else "")
        out.append(f"| version | `{e['package']}` | {e['old']} | {e['new']} | {note} |")
    for e in rep["license_changes"]:
        out.append(f"| license | `{e['package']}` | {_lic(e['old'])} | {_lic(e['new'])} | "
                   f"{'**' + e['note'] + '**' if e['note'] else ''} |")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sbom-json-diff-viewer", description=__doc__)
    p.add_argument("old", help="the older SBOM (CycloneDX or SPDX 2.x JSON)")
    p.add_argument("new", help="the newer SBOM")
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    p.add_argument("--json", action="store_true", help="same as --format json")
    p.add_argument("--fail-on-change", action="store_true", help="exit 1 on any difference, not just risky ones")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        rep = diff(load_sbom(a.old), load_sbom(a.new))
    except (OSError, InputError, UnicodeDecodeError) as exc:
        print(f"sbom-json-diff-viewer: {exc}", file=sys.stderr)
        return 2
    fmt = "json" if a.json else a.format
    print(json.dumps(rep, indent=2) if fmt == "json" else render_markdown(rep) if fmt == "markdown" else render_text(rep))
    s = rep["summary"]
    risky = s["downgrades"] or s["license_changes"]
    return 1 if risky or (a.fail_on_change and has_changes(rep)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
