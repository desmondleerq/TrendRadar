from abc import ABC, abstractmethod
from typing import List, Dict, Any
from ..models.schemas import DimensionResult, Finding, Severity
import re


class RepoFile:
    def __init__(self, path: str, content: str, size: int = 0):
        self.path = path
        self.content = content
        self.size = size
        self.lines = content.splitlines()
        self.ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        self.name = path.rsplit("/", 1)[-1]


class BaseAnalyzer(ABC):
    key: str = ""
    name: str = ""
    weight: float = 0.1
    icon: str = "🔍"

    def __init__(self):
        self.findings: List[Finding] = []
        self._score = 100.0

    def deduct(self, points: float, max_deductions: float = None):
        self._score = max(0, self._score - points)

    def add_finding(self, severity: Severity, title: str, description: str,
                    recommendation: str, file: str = None, line: int = None,
                    code_snippet: str = None, deduct: float = None):
        f = Finding(
            severity=severity,
            title=title,
            description=description,
            recommendation=recommendation,
            file=file,
            line=line,
            code_snippet=code_snippet,
            category=self.name,
        )
        self.findings.append(f)
        if deduct is None:
            deduct = {
                Severity.CRITICAL: 20,
                Severity.HIGH: 10,
                Severity.MEDIUM: 5,
                Severity.LOW: 2,
                Severity.INFO: 0,
            }[severity]
        self.deduct(deduct)

    def search_pattern(self, files: List[RepoFile], pattern: str,
                       extensions: List[str] = None) -> List[tuple]:
        """Returns list of (file, line_number, matched_line)"""
        results = []
        rx = re.compile(pattern, re.IGNORECASE)
        for f in files:
            if extensions and f.ext not in extensions:
                continue
            for i, line in enumerate(f.lines, 1):
                if rx.search(line):
                    results.append((f, i, line.strip()))
        return results

    def file_exists(self, files: List[RepoFile], patterns: List[str]) -> bool:
        for f in files:
            for p in patterns:
                if re.search(p, f.path, re.IGNORECASE):
                    return True
        return False

    def get_files_by_ext(self, files: List[RepoFile], exts: List[str]) -> List[RepoFile]:
        return [f for f in files if f.ext in exts]

    def score_to_grade(self, score: float) -> str:
        if score >= 90: return "A+"
        if score >= 85: return "A"
        if score >= 80: return "A-"
        if score >= 75: return "B+"
        if score >= 70: return "B"
        if score >= 65: return "B-"
        if score >= 60: return "C+"
        if score >= 55: return "C"
        if score >= 50: return "C-"
        if score >= 40: return "D"
        return "F"

    @abstractmethod
    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        pass

    def build_result(self, summary: str) -> DimensionResult:
        score = max(0, min(100, round(self._score, 1)))
        return DimensionResult(
            key=self.key,
            name=self.name,
            score=score,
            weight=self.weight,
            grade=self.score_to_grade(score),
            findings=self.findings,
            summary=summary,
            icon=self.icon,
        )
