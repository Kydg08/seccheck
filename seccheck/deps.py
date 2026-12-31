"""의존성 목록 읽기. 패키지 매니저를 실행하지 않고 파일만 해석한다."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from .model import Finding, Report, severity_rank
from .osvdb import STALE_DAYS, Database, DatabaseMissing
from .versions import version_key


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str


@dataclass
class Parsed:
    packages: set[Package] = field(default_factory=set)
    unpinned: list[str] = field(default_factory=list)  # 버전이 확정되지 않아 대조할 수 없는 항목


# ---------- JavaScript / TypeScript ----------


def parse_package_lock(text: str) -> Parsed:
    data, out = json.loads(text), Parsed()

    def add(name, version):
        if name and isinstance(version, str):
            if version.startswith("npm:"):  # v1 별칭: npm:실제이름@버전
                name, _, version = version[4:].rpartition("@")
            out.packages.add(Package("npm", name, version))

    if "packages" in data:
        for path, entry in data["packages"].items():
            if "node_modules/" in path and not entry.get("link"):
                add(entry.get("name") or path.rpartition("node_modules/")[2], entry.get("version"))
        return out

    def walk(deps):
        for name, entry in (deps or {}).items():
            add(name, entry.get("version"))
            walk(entry.get("dependencies"))

    walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text: str) -> Parsed:
    out, name = Parsed(), None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            first = line.rstrip(":").split(",")[0].strip().strip('"')
            m = re.match(r"^(@?[^@]+)@(?:npm:(@?[^@]+)@)?(.*)$", first)
            name = (m.group(2) or m.group(1)) if m else None
            if m and re.match(r"(workspace|link|portal|file):", m.group(3)):
                name = None
        elif name and (m := re.match(r'^\s+version:?\s+"?([^"\s]+)"?$', line)):
            out.packages.add(Package("npm", name, m.group(1)))
            name = None
    return out


def parse_pnpm_lock(text: str) -> Parsed:
    out, inside = Parsed(), False
    for line in text.splitlines():
        if re.match(r"^\S", line):
            inside = line.startswith("packages:")
        elif inside and (m := re.match(r"^  (['\"]?)(/?[^\s'\"].*?)\1:", line)):
            key = m.group(2).lstrip("/").split("(")[0]
            # v6+: 이름@버전 / v5: 이름/버전_peer
            m = re.match(r"^(@[^/]+/[^@/]+|[^@/]+)[@/](\d[^_/]*)", key)
            if m:
                out.packages.add(Package("npm", m.group(1), m.group(2)))
    return out


def parse_package_json(text: str) -> Parsed:
    """잠금 파일이 없을 때만 쓴다. 정확히 고정된 버전만 대조할 수 있다."""
    data, out = json.loads(text), Parsed()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if re.match(r"^=?\d+\.\d+\.\d+(-[\w.-]+)?$", str(spec)):
                out.packages.add(Package("npm", name, spec.lstrip("=")))
            else:
                out.unpinned.append(f"{name}@{spec}")
    return out


# ---------- Python ----------

_REQ = re.compile(r"^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def parse_requirements(path: Path, root: Path, seen: set[Path]) -> Parsed:
    out = Parsed()
    path = path.resolve()
    if path in seen:
        return out
    seen.add(path)
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    for raw in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if m := re.match(r"^(?:-r|-c|--requirement|--constraint)[ =]?\s*(\S+)", line):
            child = (path.parent / m.group(1)).resolve()
            # 검사 대상 폴더 밖의 파일은 읽지 않는다.
            if child.is_relative_to(root) and child.is_file():
                sub = parse_requirements(child, root, seen)
                out.packages |= sub.packages
                out.unpinned += sub.unpinned
            else:
                out.unpinned.append(line)
            continue
        if line.startswith("-") and not line.startswith(("-e", "--editable")):
            continue
        spec = re.split(r"\s--|;", line)[0].strip()
        m = _REQ.match(spec)
        pin = m and re.match(r"^\(?={2,3}\s*([^\s,*)]+)\)?$", m.group(2).strip())
        if pin:
            out.packages.add(Package("PyPI", m.group(1), pin.group(1)))
        else:
            out.unpinned.append(spec)
    return out


def parse_toml_lock(text: str) -> Parsed:
    """poetry.lock, uv.lock, pdm.lock 은 모두 [[package]] 목록이다."""
    out = Parsed()
    for pkg in tomllib.loads(text).get("package", []):
        source = pkg.get("source") or {}
        local = isinstance(source, dict) and {"editable", "virtual", "directory"} & source.keys()
        if pkg.get("name") and pkg.get("version") and not local:
            out.packages.add(Package("PyPI", pkg["name"], pkg["version"]))
    return out


def parse_pipfile_lock(text: str) -> Parsed:
    data, out = json.loads(text), Parsed()
    for section in ("default", "develop"):
        for name, entry in (data.get(section) or {}).items():
            version = entry.get("version", "")
            if version.startswith("=="):
                out.packages.add(Package("PyPI", name, version.lstrip("=")))
            else:
                out.unpinned.append(name)
    return out


def parse_pyproject(text: str) -> Parsed:
    data, out = tomllib.loads(text), Parsed()
    project = data.get("project") or {}
    specs = list(project.get("dependencies") or [])
    for extra in (project.get("optional-dependencies") or {}).values():
        specs += extra
    for spec in specs:
        m = _REQ.match(spec.split(";")[0].strip())
        pin = m and re.match(r"^==\s*([^\s,*]+)$", m.group(2).strip())
        if pin:
            out.packages.add(Package("PyPI", m.group(1), pin.group(1)))
        else:
            out.unpinned.append(spec)
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    out.unpinned += [f"{name} {spec}" for name, spec in poetry.items() if name != "python"]
    return out


# ---------- Bun ----------


def parse_bun_lock(text: str) -> Parsed:
    out = Parsed()
    for m in re.finditer(r'^\s+"[^"]+":\s*\["(@?[^@"]+)@(\d[^"]*)"', text, re.M):
        out.packages.add(Package("npm", m.group(1), m.group(2)))
    return out


# ---------- PHP ----------


def parse_composer_lock(text: str) -> Parsed:
    data, out = json.loads(text), Parsed()
    for pkg in (data.get("packages") or []) + (data.get("packages-dev") or []):
        version = pkg["version"]
        if version.startswith("dev-"):
            out.unpinned.append(f"{pkg['name']} {version}")
        else:
            out.packages.add(Package("Packagist", pkg["name"], version.removeprefix("v")))
    return out


def parse_composer_json(text: str) -> Parsed:
    data, out = json.loads(text), Parsed()
    for section in ("require", "require-dev"):
        for name, spec in dict(data.get(section) or {}).items():
            if "/" not in name:  # php, ext-*
                continue
            if re.match(r"^v?\d+\.\d+\.\d+$", spec):
                out.packages.add(Package("Packagist", name, spec.removeprefix("v")))
            else:
                out.unpinned.append(f"{name} {spec}")
    return out


# ---------- Go ----------


def parse_go_mod(text: str) -> Parsed:
    out, block, required, replaced = Parsed(), "", {}, {}
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if m := re.match(r"^(\w+)\s*\($", line):
            block = m.group(1)
            continue
        if line == ")":
            block = ""
            continue
        words = line.replace('"', "").split()
        if not block and words:
            verb, words = words[0], words[1:]
        else:
            verb = block
        if verb == "require" and len(words) >= 2:
            required[words[0]] = words[1]
        elif verb == "replace" and "=>" in words:
            at = words.index("=>")
            replaced[words[0]] = words[at + 1 :]
        elif verb == "toolchain" and words and re.match(r"^go\d", words[0]):
            out.packages.add(Package("Go", "stdlib", words[0][2:]))
    for name, version in required.items():
        target = replaced.get(name)
        if target and len(target) < 2:
            continue  # 로컬 폴더로 교체됨
        name, version = target[:2] if target else (name, version)
        out.packages.add(Package("Go", name, version.removeprefix("v")))
    return out


# ---------- Java / Kotlin ----------


def _xml(text: str) -> ET.Element:
    # 엔티티 확장 공격을 막기 위해 DTD가 있는 파일은 해석하지 않는다.
    if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("DTD가 있는 XML")
    root = ET.fromstring(text)
    for node in root.iter():
        node.tag = str(node.tag).rpartition("}")[2]
    return root


def parse_pom(text: str) -> Parsed:
    root, out = _xml(text), Parsed()
    props = {p.tag: (p.text or "").strip() for p in root.findall("properties/*")}
    for key in ("version", "groupId"):
        value = (root.findtext(key) or root.findtext(f"parent/{key}") or "").strip()
        props[f"project.{key}"] = value

    def resolve(value: str) -> str:
        for _ in range(5):
            value = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1)) or m.group(0), value)
        return value.strip()

    managed = {}
    for dep in root.findall("dependencyManagement/dependencies/dependency"):
        managed[(resolve(dep.findtext("groupId", "")), resolve(dep.findtext("artifactId", "")))] = dep.findtext("version", "")
    nodes = [*root.findall("dependencies/dependency"), *root.findall("dependencyManagement/dependencies/dependency")]
    nodes += root.findall("parent")
    for dep in nodes:
        group, artifact = resolve(dep.findtext("groupId", "")), resolve(dep.findtext("artifactId", ""))
        version = resolve(dep.findtext("version") or managed.get((group, artifact), ""))
        if re.match(r"^\d[\w.+-]*$", version):
            out.packages.add(Package("Maven", f"{group}:{artifact}", version))
        else:
            out.unpinned.append(f"{group}:{artifact}")
    if out.packages:
        out.unpinned.append("간접 의존성 전체 (pom.xml에는 직접 의존성만 있음)")
    return out


def parse_gradle(text: str) -> Parsed:
    """build.gradle, build.gradle.kts, gradle.lockfile의 '그룹:이름:버전' 표기."""
    out = Parsed()
    text = re.sub(r"^\s*(//|#).*$", "", text, flags=re.M)
    for m in re.finditer(r"(?:^|['\"])([\w.-]+\.[\w.-]+|\w[\w-]*):([\w.-]+)(?::([^'\"=\s:@]+))?(?=['\"=:@])", text, re.M):
        group, artifact, version = m.groups()
        if version and re.match(r"^\d[\w.-]*$", version) and not version.endswith("+"):
            out.packages.add(Package("Maven", f"{group}:{artifact}", version))
        elif "." in group:
            out.unpinned.append(f"{group}:{artifact}")
    return out


def parse_version_catalog(text: str) -> Parsed:
    data, out = tomllib.loads(text), Parsed()
    versions = data.get("versions") or {}
    for lib in (data.get("libraries") or {}).values():
        if isinstance(lib, str):
            name, _, version = lib.rpartition(":")
        else:
            name = lib.get("module") or f"{lib.get('group')}:{lib.get('name')}"
            version = lib.get("version")
            if isinstance(version, dict):
                version = versions.get(version.get("ref"), version)
        if isinstance(version, str) and re.match(r"^\d[\w.-]*$", version):
            out.packages.add(Package("Maven", name, version))
        else:
            out.unpinned.append(name)
    return out


# ---------- Ruby ----------


def parse_gemfile_lock(text: str) -> Parsed:
    out, section = Parsed(), ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
        elif section == "GEM" and (m := re.match(r"^ {4}(\S+) \((\d[^)\s]*)\)$", line)):
            # 1.15.0-x86_64-linux 처럼 붙는 플랫폼 이름은 뗀다.
            out.packages.add(Package("RubyGems", m.group(1), m.group(2).split("-")[0]))
    return out


def parse_gemfile(text: str) -> Parsed:
    out = Parsed()
    for m in re.finditer(r"^\s*gem\s+['\"]([\w.-]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", text, re.M):
        spec = (m.group(2) or "").lstrip("= ")
        if re.match(r"^\d[\w.]*$", spec):
            out.packages.add(Package("RubyGems", m.group(1), spec))
        else:
            out.unpinned.append(f"{m.group(1)} {spec}".strip())
    return out


# ---------- .NET ----------


def parse_dotnet_xml(text: str) -> Parsed:
    """*.csproj, Directory.Packages.props, packages.config"""
    root, out = _xml(text), Parsed()
    for node in root.iter():
        if node.tag not in ("PackageReference", "PackageVersion", "package"):
            continue
        name = node.get("Include") or node.get("Update") or node.get("id")
        version = node.get("Version") or node.get("version") or node.get("VersionOverride") or node.findtext("Version") or ""
        exact = re.match(r"^\[?(\d[\w.-]*)\]?$", version.strip())
        if name and exact:
            out.packages.add(Package("NuGet", name, exact.group(1)))
        elif name:
            out.unpinned.append(name)
    return out


def parse_nuget_lock(text: str) -> Parsed:
    out = Parsed()
    for framework in (json.loads(text).get("dependencies") or {}).values():
        for name, entry in framework.items():
            if entry.get("resolved"):
                out.packages.add(Package("NuGet", name, entry["resolved"]))
    return out


# ---------- Rust ----------


def parse_cargo_lock(text: str) -> Parsed:
    out = Parsed()
    for pkg in tomllib.loads(text).get("package", []):
        if str(pkg.get("source", "")).startswith(("registry+", "sparse+")):
            out.packages.add(Package("crates.io", pkg["name"], pkg["version"]))
    return out


# ---------- HTML의 <script src> ----------

_CDNJS_TO_NPM = {
    "twitter-bootstrap": "bootstrap",
    "angular.js": "angular",
    "lodash.js": "lodash",
    "moment.js": "moment",
    "handlebars.js": "handlebars",
    "underscore.js": "underscore",
    "jqueryui": "jquery-ui",
    "three.js": "three",
    "Chart.js": "chart.js",
    "backbone.js": "backbone",
}
_VER = r"(\d+\.\d+\.\d+(?:-[\w.]+)?)"
_SCRIPT_URLS = [
    re.compile(rf"(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh)/((?:@[\w.-]+/)?[\w.-]+)@{_VER}"),
    re.compile(rf"(?:cdnjs\.cloudflare\.com|ajax\.googleapis\.com)/ajax/libs/([\w.-]+)/{_VER}/"),
    re.compile(rf"(?:maxcdn|stackpath|netdna)\.bootstrapcdn\.com/(bootstrap)/{_VER}/"),
    re.compile(rf"(?:^|/)(jquery|bootstrap|lodash|moment|angular|vue|axios|handlebars)[-.]{_VER}(?:\.\w+)*\.js"),
]


def package_from_script_url(url: str) -> Package | None:
    if m := re.search(rf"code\.jquery\.com/ui/{_VER}/", url):
        return Package("npm", "jquery-ui", m.group(1))
    for pattern in _SCRIPT_URLS:
        if m := pattern.search(url):
            return Package("npm", _CDNJS_TO_NPM.get(m.group(1), m.group(1)), m.group(2))
    return None


# ---------- 폴더 전체 ----------

_LOCKS = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "poetry.lock": parse_toml_lock,
    "uv.lock": parse_toml_lock,
    "pdm.lock": parse_toml_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "bun.lock": parse_bun_lock,
    "composer.lock": parse_composer_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "packages.lock.json": parse_nuget_lock,
    "Cargo.lock": parse_cargo_lock,
    "gradle.lockfile": parse_gradle,
}
_JS_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
_PY_LOCKS = {"poetry.lock", "uv.lock", "pdm.lock"}
# 잠금 파일이 없을 때만 읽는 목록: {파일명: (해석기, 대신하는 잠금 파일)}
_MANIFESTS = {
    "package.json": (parse_package_json, _JS_LOCKS),
    "pyproject.toml": (parse_pyproject, _PY_LOCKS),
    "composer.json": (parse_composer_json, {"composer.lock"}),
    "go.mod": (parse_go_mod, set()),
    "pom.xml": (parse_pom, set()),
    "build.gradle": (parse_gradle, {"gradle.lockfile"}),
    "build.gradle.kts": (parse_gradle, {"gradle.lockfile"}),
    "libs.versions.toml": (parse_version_catalog, {"gradle.lockfile"}),
    "Gemfile": (parse_gemfile, {"Gemfile.lock"}),
    "packages.config": (parse_dotnet_xml, set()),
    "Directory.Packages.props": (parse_dotnet_xml, {"packages.lock.json"}),
}
_DOTNET_PROJECTS = {".csproj", ".fsproj", ".vbproj"}
_UNSUPPORTED = {
    "bun.lockb": "Bun 이진 형식",
    "pubspec.lock": "Dart",
    "mix.lock": "Elixir",
    "Package.resolved": "Swift",
}


def collect(root: Path, files: list[Path], report: Report) -> dict[Package, list[str]]:
    """{패키지: [발견된 파일]}. 해석하지 못한 파일은 report에 남긴다."""
    found: dict[Package, list[str]] = {}
    names_by_dir: dict[Path, set[str]] = {}
    for path in files:
        names_by_dir.setdefault(path.parent, set()).add(path.name)

    def has_lock(path: Path, locks: set[str]) -> bool:
        """모노레포에서는 잠금 파일이 상위 폴더에 있다."""
        folder = path.parent
        while True:
            if names_by_dir.get(folder, set()) & locks:
                return True
            if folder == root:
                return False
            folder = folder.parent

    seen: set[Path] = set()
    for path in files:
        rel = path.relative_to(root).as_posix()
        if path.name in _UNSUPPORTED:
            report.notices.append(f"{rel}: {_UNSUPPORTED[path.name]} 의존성은 아직 지원하지 않아 검사하지 않았습니다.")
            continue
        is_requirements = path.suffix == ".txt" and (
            path.name.startswith("requirements") or path.parent.name == "requirements"
        )
        parser = _LOCKS.get(path.name)
        if path.name in _MANIFESTS:
            manifest, locks = _MANIFESTS[path.name]
            parser = None if has_lock(path, locks) else manifest
        elif path.suffix in _DOTNET_PROJECTS and not has_lock(path, {"packages.lock.json"}):
            parser = parse_dotnet_xml
        try:
            if parser:
                parsed = parser(path.read_text(encoding="utf-8-sig"))
            elif is_requirements:
                parsed = parse_requirements(path, root, seen)
            else:
                continue
        except (ValueError, AttributeError, TypeError, KeyError, OSError, ET.ParseError) as exc:
            report.errors.append(f"{rel}: 의존성 파일을 해석하지 못했습니다 ({type(exc).__name__}).")
            continue
        for package in parsed.packages:
            found.setdefault(package, []).append(rel)
        if parsed.unpinned:
            sample = ", ".join(parsed.unpinned[:5]) + (" ..." if len(parsed.unpinned) > 5 else "")
            report.notices.append(
                f"{rel}: 버전이 확정되지 않은 의존성 {len(parsed.unpinned)}개는 대조하지 못했습니다 ({sample}). "
                "잠금 파일을 만들면 검사할 수 있습니다."
            )
    return found


def check(found: dict[Package, list[str]], db_path: Path, report: Report) -> None:
    """수집한 패키지를 로컬 취약점 DB와 대조한다."""
    if not found:
        return
    try:
        db = Database(db_path)
    except DatabaseMissing as exc:
        report.errors.append(f"의존성 {len(found)}개를 검사하지 못했습니다. {exc}")
        return
    try:
        checked = 0
        missing = set()
        for package, places in sorted(found.items(), key=lambda kv: (kv[0].ecosystem, kv[0].name, kv[0].version)):
            if version_key(package.ecosystem, package.version) is None:
                report.notices.append(f"{package.name}: 버전 '{package.version}'을 해석할 수 없어 대조하지 못했습니다.")
                continue
            try:
                vulns = db.lookup(package.ecosystem, package.name, package.version)
            except DatabaseMissing as exc:
                missing.add(str(exc))
                continue
            checked += 1
            if vulns:
                report.findings.append(_to_finding(package, places, vulns, db))
        report.errors += sorted(missing)
        report.checked.append(f"의존성 {checked}개를 OSV 취약점 DB와 대조")
        for eco in sorted({p.ecosystem for p in found} & db.meta.keys()):
            if (age := db.age_days(eco)) >= STALE_DAYS:
                report.notices.append(f"{eco} 취약점 DB가 {age}일 전 것입니다. 'seccheck update-db'로 갱신하세요.")
    finally:
        db.close()


def _to_finding(package: Package, places: list[str], vulns: list[dict], db: Database) -> Finding:
    vulns.sort(key=lambda v: (severity_rank(v["severity"]), v["id"]))
    target, remaining = db.safe_version(package.ecosystem, package.name, vulns)
    if any(v["id"].startswith("MAL-") for v in vulns):
        fix = "악성 패키지로 신고된 버전입니다. 제거하고, 설치했던 환경의 비밀키를 교체하세요."
    elif target:
        fix = f"{package.name} {target} 이상으로 업데이트"
        if remaining:
            ids = ", ".join(v["id"] for v in remaining[:3])
            fix += f" (단, {len(remaining)}건은 수정 버전 정보가 없음: {ids})"
    else:
        fix = "수정 버전 정보가 없습니다. 대체 패키지를 검토하세요."
    return Finding(
        category="dependency",
        rule="known-vulnerability",
        severity=vulns[0]["severity"],
        title=f"{package.name} {package.version}: 알려진 취약점 {len(vulns)}건",
        location=", ".join(sorted(set(places))),
        fix=fix,
        cwe="CWE-1395",
        confirmed=True,
        refs=vulns,
    )
