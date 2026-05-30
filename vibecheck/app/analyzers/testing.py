import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class TestingAnalyzer(BaseAnalyzer):
    key = "testing"
    name = "Testing"
    weight = 0.12
    icon = "🧪"

    TEST_FRAMEWORKS = {
        "py": ["pytest", "unittest", "nose2", "doctest"],
        "js": ["jest", "mocha", "jasmine", "vitest", "cypress", "playwright", "@testing-library"],
        "ts": ["jest", "mocha", "jasmine", "vitest", "cypress", "playwright", "@testing-library"],
        "tsx": ["jest", "vitest", "@testing-library"],
        "jsx": ["jest", "vitest", "@testing-library"],
        "rb": ["rspec", "minitest", "test-unit"],
        "go": ["testing", "testify"],
        "java": ["junit", "testng", "mockito"],
    }

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        test_files = [f for f in files if self._is_test_file(f)]
        code_files = [f for f in files if self._is_code_file(f) and not self._is_test_file(f)]

        if not code_files:
            return self.build_result("No analyzable code files found.")

        if not test_files:
            self.add_finding(
                Severity.CRITICAL,
                "No Test Files Found",
                "Zero test files were detected in this project. Vibe-coded projects often skip tests entirely.",
                "Add unit tests immediately. Aim for at least 60% code coverage before production.",
                deduct=50,
            )
            return self.build_result(
                "No tests found. This is the #1 sign of a vibe-coded app not ready for production. "
                "Untested code leads to silent failures in production."
            )

        test_ratio = len(test_files) / max(len(code_files), 1)
        test_lines = sum(len(f.lines) for f in test_files)
        code_lines = sum(len(f.lines) for f in code_files)
        line_ratio = test_lines / max(code_lines, 1)

        if line_ratio < 0.05:
            self.add_finding(
                Severity.CRITICAL,
                "Extremely Low Test Coverage (< 5%)",
                f"Test code ({test_lines} lines) covers only {line_ratio*100:.1f}% of production code ({code_lines} lines).",
                "Substantially increase test coverage. Critical paths need unit and integration tests.",
                deduct=35,
            )
        elif line_ratio < 0.15:
            self.add_finding(
                Severity.HIGH,
                "Low Test Coverage (< 15%)",
                f"Test-to-code ratio is {line_ratio*100:.1f}%. Industry standard is 50%+.",
                "Write more tests focusing on business logic and critical user paths.",
                deduct=20,
            )
        elif line_ratio < 0.30:
            self.add_finding(
                Severity.MEDIUM,
                "Moderate Test Coverage",
                f"Test-to-code ratio is {line_ratio*100:.1f}%. Consider increasing to 50%+.",
                "Add tests for edge cases, error paths, and integration scenarios.",
                deduct=8,
            )

        all_content = " ".join(f.content for f in test_files)
        has_mocks = bool(re.search(r'(?i)(mock|patch|stub|spy|sinon|jest\.fn)', all_content))
        has_assertions = bool(re.search(r'(?i)(assert|expect|should|toBe|toEqual|assertEqual)', all_content))
        has_integration = bool(re.search(r'(?i)(integration|e2e|end.to.end|supertest|TestClient|httpx)', all_content))
        has_coverage_config = self.file_exists(files, [r'\.coveragerc', r'coverage\.xml', r'jest\.config', r'pytest\.ini', r'setup\.cfg', r'pyproject\.toml'])

        framework_detected = None
        dep_files = [f for f in files if f.name in ("package.json", "requirements.txt", "Gemfile", "go.mod", "pom.xml")]
        for f in dep_files:
            for ext, frameworks in self.TEST_FRAMEWORKS.items():
                for fw in frameworks:
                    if fw in f.content:
                        framework_detected = fw
                        break

        if not has_assertions:
            self.add_finding(
                Severity.HIGH,
                "Test Files May Lack Assertions",
                "Test files were found but no assertion patterns were detected. Tests without assertions pass trivially.",
                "Ensure all tests have meaningful assertions verifying expected behavior.",
                deduct=12,
            )

        if not has_mocks and len(code_files) > 5:
            self.add_finding(
                Severity.MEDIUM,
                "No Test Mocking/Stubbing Detected",
                "No mocking libraries or patterns found. Tests may be tightly coupled to external dependencies.",
                "Use mocks/stubs to isolate units under test and enable fast, reliable testing.",
                deduct=5,
            )

        if not has_integration:
            self.add_finding(
                Severity.MEDIUM,
                "No Integration Tests Detected",
                "No integration or end-to-end tests found. Unit tests alone are insufficient for production.",
                "Add integration tests covering critical API endpoints and user flows.",
                deduct=8,
            )

        if not has_coverage_config:
            self.add_finding(
                Severity.LOW,
                "No Coverage Configuration",
                "No code coverage tool configuration found. You can't improve what you don't measure.",
                "Configure pytest-cov, Istanbul, or similar to track and enforce coverage thresholds.",
                deduct=3,
            )

        trivial_tests = 0
        for f in test_files:
            if len(f.lines) < 10:
                trivial_tests += 1
        if trivial_tests > len(test_files) * 0.5:
            self.add_finding(
                Severity.MEDIUM,
                "Many Trivial Test Files",
                f"{trivial_tests} test file(s) have fewer than 10 lines and may be placeholder tests.",
                "Replace placeholder tests with meaningful test cases.",
                deduct=6,
            )

        score = self._score
        if score >= 80:
            summary = f"Good test coverage: {len(test_files)} test file(s), {line_ratio*100:.0f}% line ratio. Keep it up!"
        elif score >= 60:
            summary = f"Adequate testing: {len(test_files)} test file(s) found but coverage and quality need improvement."
        else:
            summary = f"Insufficient testing: {len(test_files)} test file(s) with poor coverage ({line_ratio*100:.0f}%). Production deployments without adequate tests are high-risk."

        return self.build_result(summary)

    def _is_test_file(self, f: RepoFile) -> bool:
        path = f.path.lower()
        return (
            "/test" in path or "/tests/" in path or "/spec/" in path or
            "test_" in f.name.lower() or "_test." in f.name.lower() or
            ".spec." in f.name.lower() or ".test." in f.name.lower() or
            "/__tests__/" in path
        )

    def _is_code_file(self, f: RepoFile) -> bool:
        return f.ext in {"py", "js", "ts", "jsx", "tsx", "rb", "go", "java", "cs", "php", "rs", "swift", "kt"}
