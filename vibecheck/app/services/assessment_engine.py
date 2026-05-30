import asyncio
from typing import List, Callable, Awaitable, Optional
from ..analyzers.base import RepoFile
from ..analyzers.security import SecurityAnalyzer
from ..analyzers.testing import TestingAnalyzer
from ..analyzers.error_handling import ErrorHandlingAnalyzer
from ..analyzers.code_quality import CodeQualityAnalyzer
from ..analyzers.observability import ObservabilityAnalyzer
from ..analyzers.dependencies import DependenciesAnalyzer
from ..analyzers.cicd import CICDAnalyzer
from ..analyzers.performance import PerformanceAnalyzer
from ..analyzers.environment import EnvironmentAnalyzer
from ..analyzers.documentation import DocumentationAnalyzer
from ..analyzers.ai_reviewer import AIReviewer
from ..models.schemas import Assessment, AssessmentStatus


ANALYZERS = [
    SecurityAnalyzer,
    ErrorHandlingAnalyzer,
    TestingAnalyzer,
    ObservabilityAnalyzer,
    CodeQualityAnalyzer,
    DependenciesAnalyzer,
    CICDAnalyzer,
    PerformanceAnalyzer,
    EnvironmentAnalyzer,
    DocumentationAnalyzer,
]


ProgressCallback = Callable[[str, int, Optional[dict]], Awaitable[None]]


async def run_assessment(
    assessment: Assessment,
    files: List[RepoFile],
    progress_cb: ProgressCallback,
) -> Assessment:
    assessment.status = AssessmentStatus.RUNNING
    assessment.total_files_analyzed = len(files)

    await progress_cb("Running security analysis...", 72, None)

    async def run_one(analyzer_cls):
        analyzer = analyzer_cls()
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, analyzer.analyze, files)
        return result

    tasks = [run_one(cls) for cls in ANALYZERS]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    analyzer_names = [cls.name for cls in ANALYZERS]
    for name, result in zip(analyzer_names, results):
        if isinstance(result, Exception):
            from ..models.schemas import DimensionResult, Severity, Finding
            result = DimensionResult(
                key=name.lower().replace(" ", "_"),
                name=name,
                score=50.0,
                weight=0.10,
                grade="C",
                findings=[],
                summary=f"Analysis failed: {str(result)[:100]}",
                icon="❓",
            )
        assessment.dimensions.append(result)
        await progress_cb(f"✓ {result.name}: {result.score:.0f}/100", 75, {
            "dimension": result.key,
            "score": result.score,
            "findings": len(result.findings),
        })

    assessment.compute_overall()

    await progress_cb("🤖 Running AI deep analysis (Claude)...", 85, None)

    reviewer = AIReviewer()
    ai_result = await reviewer.review(assessment, files)

    assessment.ai_summary = ai_result.get("summary", "")
    assessment.ai_key_risks = ai_result.get("key_risks", [])
    assessment.ai_quick_wins = ai_result.get("quick_wins", [])
    assessment.ai_verdict_reasoning = ai_result.get("verdict_reasoning", "")
    assessment.vibe_indicators = ai_result.get("vibe_indicators", [])

    await progress_cb("Finalizing report...", 96, None)

    from datetime import datetime
    assessment.completed_at = datetime.utcnow()
    assessment.status = AssessmentStatus.COMPLETED

    return assessment
