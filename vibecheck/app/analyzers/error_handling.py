import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class ErrorHandlingAnalyzer(BaseAnalyzer):
    key = "error_handling"
    name = "Error Handling"
    weight = 0.14
    icon = "⚡"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        py_files = self.get_files_by_ext(files, ["py"])
        js_files = self.get_files_by_ext(files, ["js", "ts", "jsx", "tsx"])
        all_code = py_files + js_files

        if not all_code:
            return self.build_result("No code files to analyze for error handling.")

        self._analyze_python(py_files)
        self._analyze_javascript(js_files)
        self._check_global_handler(files)
        self._check_input_validation(all_code)

        total = len(self.findings)
        critical = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)

        if total == 0:
            summary = "Error handling looks solid. Exceptions are properly caught and handled."
        elif critical > 0 or high > 3:
            summary = f"Significant error handling gaps: {high} high-severity issues. Unhandled errors crash production apps."
        else:
            summary = f"{total} error handling issue(s) found. Address these before production to prevent silent failures."

        return self.build_result(summary)

    def _analyze_python(self, files: List[RepoFile]):
        for f in files:
            content = f.content
            lines = f.lines

            bare_except_positions = []
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped == "except:" or re.match(r'^except\s*:\s*$', stripped):
                    bare_except_positions.append(i)

            for pos in bare_except_positions[:3]:
                next_lines = lines[pos:min(pos+3, len(lines))]
                next_content = " ".join(l.strip() for l in next_lines)
                if re.search(r'^\s*pass\s*$|^\s*\.\.\.\s*$', "\n".join(next_lines)):
                    self.add_finding(
                        Severity.HIGH,
                        "Silent Exception Swallowed",
                        f"Bare `except:` followed by `pass` in `{f.path}` at line {pos}. Errors are silently discarded.",
                        "Log the exception at minimum: `except Exception as e: logger.error('...', exc_info=True)`",
                        f.path, pos, lines[pos-1].strip() if pos <= len(lines) else None, 12,
                    )
                else:
                    self.add_finding(
                        Severity.HIGH,
                        "Bare except: Clause",
                        f"Bare `except:` catches everything including SystemExit and KeyboardInterrupt in `{f.path}` line {pos}.",
                        "Catch specific exceptions: `except (ValueError, TypeError) as e:` — never bare `except:`.",
                        f.path, pos, lines[pos-1].strip() if pos <= len(lines) else None, 10,
                    )

            empty_excepts = []
            for i, line in enumerate(lines, 1):
                if re.match(r'^\s*except\s+\w', line):
                    next_lines_slice = lines[i:min(i+2, len(lines))]
                    for nl in next_lines_slice:
                        if re.match(r'^\s*(pass|\.\.\.)$', nl.strip()):
                            empty_excepts.append(i)
                            break

            for pos in empty_excepts[:2]:
                self.add_finding(
                    Severity.MEDIUM,
                    "Exception Silently Ignored",
                    f"Exception caught with `pass` in `{f.path}` at line {pos}. Errors disappear without a trace.",
                    "At minimum, log the exception: `logger.warning('Unexpected error', exc_info=True)`",
                    f.path, pos, deduct=6,
                )

            if re.search(r'raise\s+Exception\s*\(', content):
                self.add_finding(
                    Severity.LOW,
                    "Generic Exception Raised",
                    f"Raising generic `Exception` in `{f.path}`. Hard to catch specifically downstream.",
                    "Define and raise specific exception types for better error handling.",
                    f.path, deduct=2,
                )

    def _analyze_javascript(self, files: List[RepoFile]):
        for f in files:
            lines = f.lines

            for i, line in enumerate(lines, 1):
                if re.search(r'catch\s*\(\s*\w*\s*\)\s*\{\s*\}', line):
                    self.add_finding(
                        Severity.HIGH,
                        "Empty catch Block",
                        f"Empty catch block in `{f.path}` at line {i}. Errors vanish silently.",
                        "Handle or log the error: `catch(err) { console.error(err); throw err; }`",
                        f.path, i, line.strip(), 12,
                    )

            unhandled_promises = 0
            for i, line in enumerate(lines, 1):
                if re.search(r'\.then\s*\(', line) and not re.search(r'\.catch\s*\(', line):
                    look_ahead = " ".join(lines[i:min(i+5, len(lines))])
                    if ".catch" not in look_ahead and "await" not in line:
                        unhandled_promises += 1

            if unhandled_promises > 0:
                self.add_finding(
                    Severity.HIGH,
                    f"Unhandled Promise Rejections ({unhandled_promises})",
                    f"Found {unhandled_promises} promise chain(s) in `{f.path}` without .catch() handlers.",
                    "Add .catch() to all promise chains or use async/await with try/catch blocks.",
                    f.path, deduct=min(unhandled_promises * 3, 15),
                )

            async_without_try = 0
            in_async = False
            has_try = False
            for i, line in enumerate(lines, 1):
                if re.search(r'async\s+function|async\s+\(', line):
                    in_async = True
                    has_try = False
                if in_async and re.search(r'try\s*\{', line):
                    has_try = True
                if in_async and re.search(r'await\s+\w', line) and not has_try:
                    async_without_try += 1
                    in_async = False

            if async_without_try > 2:
                self.add_finding(
                    Severity.MEDIUM,
                    "async/await Without try/catch",
                    f"Multiple async operations in `{f.path}` without error handling may cause unhandled rejections.",
                    "Wrap async operations in try/catch or add global unhandledRejection handlers.",
                    f.path, deduct=6,
                )

    def _check_global_handler(self, files: List[RepoFile]):
        has_global_py = self.search_pattern(files, r'(?i)@app\.exception_handler|exception_handler|HTTPException', ["py"])
        has_global_js = self.search_pattern(files, r'(?i)unhandledRejection|uncaughtException|errorHandler|app\.use.*error', ["js", "ts"])

        all_code_files = [f for f in files if f.ext in {"py", "js", "ts", "jsx", "tsx"}]
        if len(all_code_files) >= 3 and not has_global_py and not has_global_js:
            self.add_finding(
                Severity.HIGH,
                "No Global Error Handler",
                "No global error handler or middleware detected. Unhandled errors will expose stack traces to users.",
                "Add a global error handler (FastAPI exception_handler, Express error middleware, etc.).",
                deduct=10,
            )

    def _check_input_validation(self, files: List[RepoFile]):
        has_validation = self.search_pattern(
            files,
            r'(?i)(pydantic|marshmallow|joi|zod|yup|cerberus|wtforms|django.*forms|express-validator)',
            ["py", "js", "ts", "json"]
        )
        has_type_hints = self.search_pattern(files, r'def\s+\w+\s*\([^)]*:\s*\w+', ["py"])

        route_files = [f for f in files if re.search(r'@app\.(get|post|put|delete|route)|router\.(get|post)', f.content)]
        if route_files and not has_validation:
            self.add_finding(
                Severity.HIGH,
                "No Input Validation Library Detected",
                "API routes found but no input validation library detected. Unvalidated inputs are a critical security and reliability risk.",
                "Use Pydantic (FastAPI), Joi/Zod (Express), or similar to validate all incoming data.",
                deduct=12,
            )
