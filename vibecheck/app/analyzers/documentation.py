import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class DocumentationAnalyzer(BaseAnalyzer):
    key = "documentation"
    name = "Documentation"
    weight = 0.04
    icon = "📚"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        self._check_readme(files)
        self._check_api_docs(files)
        self._check_changelog(files)
        self._check_license(files)
        self._check_inline_docs(files)

        score = self._score
        if score >= 80:
            summary = "Good documentation coverage with README, API docs, and inline documentation."
        elif score >= 60:
            summary = "Basic documentation present but incomplete. Critical for production handoffs."
        else:
            summary = "Documentation is sparse. Other developers (and future-you) won't understand this codebase."

        return self.build_result(summary)

    def _check_readme(self, files: List[RepoFile]):
        readme_files = [f for f in files if re.match(r'(?i)readme(\.(md|txt|rst))?$', f.name)]

        if not readme_files:
            self.add_finding(
                Severity.HIGH,
                "No README File",
                "No README file found. This is the first thing anyone looks at.",
                "Create README.md with: project description, setup instructions, usage examples, and contributing guide.",
                deduct=20,
            )
            return

        readme = readme_files[0]
        content = readme.content
        length = len(content)

        if length < 200:
            self.add_finding(
                Severity.HIGH,
                "README Too Short (< 200 chars)",
                f"README.md is only {length} characters. Likely an AI-generated placeholder.",
                "Write a comprehensive README covering setup, configuration, deployment, and usage.",
                readme.path, deduct=15,
            )
            return

        sections = {
            "installation/setup": bool(re.search(r'(?i)(install|setup|getting.started|prerequisites|requirement)', content)),
            "usage/examples": bool(re.search(r'(?i)(usage|example|how.to|quick.start|demo)', content)),
            "configuration": bool(re.search(r'(?i)(config|environment|env.var|\.env)', content)),
            "deployment": bool(re.search(r'(?i)(deploy|production|docker|heroku|vercel)', content)),
            "api/endpoints": bool(re.search(r'(?i)(api|endpoint|route|swagger|openapi)', content)),
        }

        missing = [s for s, present in sections.items() if not present]
        if len(missing) >= 3:
            self.add_finding(
                Severity.MEDIUM,
                f"README Missing Key Sections: {', '.join(missing[:3])}",
                "README exists but lacks critical sections needed for production use.",
                "Add sections for: installation, configuration, deployment, and API documentation.",
                readme.path, deduct=8,
            )
        elif len(missing) >= 1:
            self.add_finding(
                Severity.LOW,
                f"README Could Be More Complete",
                f"README is missing sections: {', '.join(missing)}.",
                "Expand README to cover all aspects of using and deploying this application.",
                readme.path, deduct=3,
            )

    def _check_api_docs(self, files: List[RepoFile]):
        all_content = " ".join(f.content for f in files)
        has_api = bool(re.search(r'@app\.(get|post|put|delete|route)|router\.(get|post)|app\.listen', all_content))

        api_doc_patterns = [
            r'swagger', r'openapi', r'fastapi.*docs', r'sphinx', r'mkdocs',
            r'docstring', r'"""', r"'''", r'@swagger', r'@api', r'apidoc',
            r'swagger-ui', r'redoc', r'stoplight'
        ]
        has_api_docs = any(re.search(p, all_content, re.IGNORECASE) for p in api_doc_patterns)

        if has_api and not has_api_docs:
            self.add_finding(
                Severity.MEDIUM,
                "No API Documentation",
                "API endpoints found but no documentation (Swagger/OpenAPI, docstrings, etc.).",
                "Add API docs: FastAPI's built-in /docs, Swagger annotations, or a docs/ directory.",
                deduct=8,
            )

    def _check_changelog(self, files: List[RepoFile]):
        has_changelog = self.file_exists(files, [r'(?i)changelog|CHANGELOG|CHANGES|HISTORY'])
        if not has_changelog:
            self.add_finding(
                Severity.INFO,
                "No CHANGELOG",
                "No changelog file found. Hard to track what changed between versions.",
                "Maintain a CHANGELOG.md following Keep a Changelog format.",
                deduct=0,
            )

    def _check_license(self, files: List[RepoFile]):
        has_license = self.file_exists(files, [r'(?i)^license(\..*)?$|^licence(\..*)?$'])
        if not has_license:
            self.add_finding(
                Severity.LOW,
                "No License File",
                "No LICENSE file found. Without a license, others technically cannot use or contribute to this code.",
                "Add a LICENSE file. Choose MIT, Apache 2.0, or GPL depending on your use case.",
                deduct=3,
            )

    def _check_inline_docs(self, files: List[RepoFile]):
        py_files = [f for f in files if f.ext == "py" and not self._is_test(f.path)]
        if not py_files:
            return

        func_count = 0
        docstring_count = 0

        for f in py_files:
            lines = f.lines
            for i, line in enumerate(lines):
                if re.match(r'^\s*(def|async def|class)\s+\w+', line):
                    func_count += 1
                    if i + 1 < len(lines):
                        next_line = lines[i + 1].strip()
                        if next_line.startswith('"""') or next_line.startswith("'''"):
                            docstring_count += 1

        if func_count > 10:
            ratio = docstring_count / func_count
            if ratio < 0.2:
                self.add_finding(
                    Severity.LOW,
                    f"Low Docstring Coverage ({ratio*100:.0f}%)",
                    f"Only {docstring_count}/{func_count} functions/classes have docstrings.",
                    "Add docstrings to public functions and classes for better maintainability.",
                    deduct=3,
                )

    def _is_test(self, path: str) -> bool:
        return "test" in path.lower() or "spec" in path.lower()
