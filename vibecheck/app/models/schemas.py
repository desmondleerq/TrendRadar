from pydantic import BaseModel, Field
from enum import Enum
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(str, Enum):
    PRODUCTION_READY = "production_ready"
    NEARLY_READY = "nearly_ready"
    NEEDS_WORK = "needs_work"
    NOT_READY = "not_ready"
    CRITICAL_ISSUES = "critical_issues"


class AssessmentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    severity: Severity
    title: str
    description: str
    file: Optional[str] = None
    line: Optional[int] = None
    recommendation: str
    category: str
    code_snippet: Optional[str] = None


class DimensionResult(BaseModel):
    key: str
    name: str
    score: float
    weight: float
    grade: str
    findings: List[Finding] = []
    summary: str
    icon: str


class VibeCodeIndicator(BaseModel):
    pattern: str
    severity: str
    description: str
    count: int


class AssessmentRequest(BaseModel):
    repo_url: Optional[str] = None
    github_token: Optional[str] = None


class Assessment(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    status: AssessmentStatus = AssessmentStatus.PENDING
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    repo_url: Optional[str] = None
    repo_name: Optional[str] = None
    repo_description: Optional[str] = None
    repo_language: Optional[str] = None
    repo_stars: Optional[int] = None
    overall_score: Optional[float] = None
    verdict: Optional[Verdict] = None
    dimensions: List[DimensionResult] = []
    ai_summary: Optional[str] = None
    ai_key_risks: List[str] = []
    ai_quick_wins: List[str] = []
    ai_verdict_reasoning: Optional[str] = None
    vibe_indicators: List[VibeCodeIndicator] = []
    total_files_analyzed: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    error: Optional[str] = None
    progress_log: List[str] = []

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

    def compute_overall(self):
        if not self.dimensions:
            return
        weighted_sum = sum(d.score * d.weight for d in self.dimensions)
        total_weight = sum(d.weight for d in self.dimensions)
        self.overall_score = round(weighted_sum / total_weight, 1)

        all_findings = [f for d in self.dimensions for f in d.findings]
        self.total_findings = len(all_findings)
        self.critical_findings = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
        self.high_findings = sum(1 for f in all_findings if f.severity == Severity.HIGH)

        s = self.overall_score
        if s >= 88:
            self.verdict = Verdict.PRODUCTION_READY
        elif s >= 72:
            self.verdict = Verdict.NEARLY_READY
        elif s >= 55:
            self.verdict = Verdict.NEEDS_WORK
        elif s >= 35:
            self.verdict = Verdict.NOT_READY
        else:
            self.verdict = Verdict.CRITICAL_ISSUES


class ProgressEvent(BaseModel):
    type: str
    message: str
    progress: int
    data: Optional[Dict[str, Any]] = None
