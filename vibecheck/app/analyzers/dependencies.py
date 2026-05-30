import re
from typing import List, Dict
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


KNOWN_VULNERABLE = {
    "django": [("2.2.", "3.0", "Use Django 4.2+ LTS"), ("3.1", "3.2", "Use Django 4.2+ LTS")],
    "flask": [("0.", "1.0", "Use Flask 3.x")],
    "requests": [("2.27", None, None)],
    "lodash": [("4.17.20", None, None)],
    "express": [("4.17", None, None)],
    "axios": [("0.", "1.0", "Use axios 1.x+")],
    "log4j": [("1.", "2.17.0", "Critical: Log4Shell vulnerability"), ("2.0", "2.17.0", "Critical: Log4Shell")],
    "spring": [("5.3.0", "5.3.20", "Use 5.3.20+")],
    "pyyaml": [("5.", "6.0", "Use PyYAML 6.0+")],
    "pillow": [("8.", "9.0", "Use Pillow 10.x")],
    "cryptography": [("3.", "41.0", "Use cryptography 41.x+")],
}


class DependenciesAnalyzer(BaseAnalyzer):
    key = "dependencies"
    name = "Dependencies"
    weight = 0.10
    icon = "📦"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        dep_files = {f.name: f for f in files if f.name in (
            "requirements.txt", "package.json", "Pipfile", "pyproject.toml",
            "Gemfile", "go.mod", "pom.xml", "build.gradle", "Cargo.toml",
            "composer.json", "yarn.lock", "package-lock.json"
        )}

        if not dep_files:
            self.add_finding(
                Severity.CRITICAL,
                "No Dependency Management File Found",
                "No requirements.txt, package.json, or similar file found. Dependencies are unmanaged.",
                "Create a dependency manifest file listing all dependencies with pinned versions.",
                deduct=40,
            )
            return self.build_result("No dependency management found. This app cannot be reliably reproduced or deployed.")

        self._analyze_python_deps(dep_files, files)
        self._analyze_node_deps(dep_files, files)
        self._check_lockfiles(dep_files, files)
        self._check_dev_prod_separation(dep_files)
        self._check_for_vulnerable_packages(dep_files)

        score = self._score
        if score >= 85:
            summary = "Dependency management is well-configured with pinned versions and proper separation."
        elif score >= 65:
            summary = "Dependency management has room for improvement. Some version pinning or lockfile issues."
        else:
            summary = "Dependency management has significant issues that could cause deployment failures or security risks."

        return self.build_result(summary)

    def _analyze_python_deps(self, dep_files: Dict, all_files: List[RepoFile]):
        req_file = dep_files.get("requirements.txt")
        if not req_file:
            pyproject = dep_files.get("pyproject.toml")
            if not pyproject:
                return

            content = pyproject.content
        else:
            content = req_file.content

        unpinned = []
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("["):
                continue
            pkg_match = re.match(r'^([A-Za-z0-9_\-]+)\s*([><=!~^]+.*)?$', line)
            if pkg_match:
                pkg_name = pkg_match.group(1)
                version_spec = pkg_match.group(2) or ""
                if not version_spec or version_spec.startswith(">=") and "<" not in version_spec:
                    unpinned.append(pkg_name)

        if len(unpinned) > 5:
            self.add_finding(
                Severity.HIGH,
                f"{len(unpinned)} Unpinned Python Dependencies",
                f"Dependencies like {', '.join(unpinned[:5])}... have no upper bound. Future updates may break production.",
                "Pin dependencies: use `package>=1.0,<2.0` or `pip freeze > requirements.txt` for exact pins.",
                req_file.path if req_file else "pyproject.toml", deduct=12,
            )
        elif len(unpinned) > 0:
            self.add_finding(
                Severity.MEDIUM,
                f"{len(unpinned)} Loosely Pinned Dependencies",
                f"Some dependencies don't have upper bounds: {', '.join(unpinned[:3])}",
                "Add upper bounds to prevent unexpected breaking changes from upstream updates.",
                deduct=5,
            )

    def _analyze_node_deps(self, dep_files: Dict, all_files: List[RepoFile]):
        pkg = dep_files.get("package.json")
        if not pkg:
            return

        try:
            import json
            data = json.loads(pkg.content)
        except Exception:
            self.add_finding(
                Severity.HIGH, "Invalid package.json",
                "package.json cannot be parsed as valid JSON.",
                "Fix the package.json syntax errors.",
                "package.json", deduct=15,
            )
            return

        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        wildcard_deps = [k for k, v in deps.items() if isinstance(v, str) and v.startswith("*")]
        range_deps = [k for k, v in deps.items() if isinstance(v, str) and v.startswith("^")]

        if wildcard_deps:
            self.add_finding(
                Severity.CRITICAL,
                f"Wildcard (*) Dependency Versions",
                f"Packages {', '.join(wildcard_deps[:3])} use wildcard versions. This is a production disaster.",
                "Pin exact versions or use specific ranges. Never use `*` in production.",
                "package.json", deduct=15,
            )

        if len(range_deps) > len(deps) * 0.7 and len(deps) > 5:
            self.add_finding(
                Severity.MEDIUM,
                f"Many Caret (^) Ranges in package.json",
                f"{len(range_deps)}/{len(deps)} dependencies use ^ ranges. Minor/patch updates can still break things.",
                "Use exact versions in production or commit a package-lock.json/yarn.lock.",
                "package.json", deduct=5,
            )

        if not data.get("engines"):
            self.add_finding(
                Severity.LOW,
                "No Node.js Engine Version Specified",
                "package.json doesn't specify the required Node.js version.",
                "Add `engines: { 'node': '>=18.0.0' }` to package.json.",
                "package.json", deduct=2,
            )

    def _check_lockfiles(self, dep_files: Dict, all_files: List[RepoFile]):
        has_py_lock = "Pipfile.lock" in dep_files or any(f.name == "poetry.lock" for f in all_files)
        has_node_lock = "package-lock.json" in dep_files or "yarn.lock" in dep_files

        has_node_pkg = "package.json" in dep_files
        has_py_req = "requirements.txt" in dep_files or "pyproject.toml" in dep_files

        if has_node_pkg and not has_node_lock:
            self.add_finding(
                Severity.HIGH,
                "Missing package-lock.json / yarn.lock",
                "No lockfile found for Node.js dependencies. Builds are not reproducible.",
                "Commit package-lock.json or yarn.lock. Lockfiles ensure reproducible builds across environments.",
                "package.json", deduct=10,
            )

    def _check_dev_prod_separation(self, dep_files: Dict):
        pkg = dep_files.get("package.json")
        if pkg:
            try:
                import json
                data = json.loads(pkg.content)
                if data.get("dependencies") and not data.get("devDependencies"):
                    self.add_finding(
                        Severity.MEDIUM,
                        "No Dev/Prod Dependency Separation in package.json",
                        "All dependencies are in `dependencies`. Dev tools (testing, linting) should be in `devDependencies`.",
                        "Move testing frameworks, linters, and build tools to `devDependencies`.",
                        "package.json", deduct=5,
                    )
            except Exception:
                pass

    def _check_for_vulnerable_packages(self, dep_files: Dict):
        all_dep_content = " ".join(f.content.lower() for f in dep_files.values())

        for pkg, vuln_versions in KNOWN_VULNERABLE.items():
            for min_v, max_v, note in vuln_versions:
                pattern = rf'{re.escape(pkg)}[=><\s]*{re.escape(min_v)}'
                if re.search(pattern, all_dep_content, re.IGNORECASE):
                    msg = f"Package `{pkg}` may be using a version with known vulnerabilities."
                    rec = note or f"Upgrade {pkg} to the latest stable version."
                    self.add_finding(
                        Severity.HIGH,
                        f"Potentially Vulnerable Package: {pkg}",
                        msg, rec, deduct=10,
                    )
                    break
