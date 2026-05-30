import asyncio
import json
import uuid
from datetime import datetime
from typing import Optional, AsyncGenerator

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from .models.schemas import Assessment, AssessmentRequest, AssessmentStatus
from .services.github_service import GitHubService, parse_github_url
from .services.assessment_engine import run_assessment

app = FastAPI(
    title="VibeCheck",
    description="AI-powered production readiness assessor for vibe-coded apps",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_assessments: dict[str, Assessment] = {}
_progress_queues: dict[str, asyncio.Queue] = {}


@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    import os
    html_path = os.path.join(os.path.dirname(__file__), "..", "static", "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.post("/api/assess")
async def start_assessment(request: AssessmentRequest, background_tasks: BackgroundTasks):
    if not request.repo_url:
        raise HTTPException(status_code=400, detail="repo_url is required")

    owner, repo = parse_github_url(request.repo_url)
    if not owner or not repo:
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub URL. Use format: https://github.com/owner/repo"
        )

    assessment = Assessment(
        repo_url=request.repo_url,
        repo_name=f"{owner}/{repo}",
    )
    _assessments[assessment.id] = assessment
    _progress_queues[assessment.id] = asyncio.Queue()

    background_tasks.add_task(
        _run_full_assessment,
        assessment.id,
        owner,
        repo,
        request.github_token,
    )

    return {"id": assessment.id, "status": "pending"}


@app.get("/api/assess/{assessment_id}/stream")
async def stream_progress(assessment_id: str):
    if assessment_id not in _assessments:
        raise HTTPException(status_code=404, detail="Assessment not found")

    return StreamingResponse(
        _event_generator(assessment_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.get("/api/assess/{assessment_id}")
async def get_assessment(assessment_id: str):
    if assessment_id not in _assessments:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return _assessments[assessment_id]


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "VibeCheck", "version": "1.0.0"}


async def _event_generator(assessment_id: str) -> AsyncGenerator[str, None]:
    queue = _progress_queues.get(assessment_id)
    assessment = _assessments.get(assessment_id)

    yield _sse("connected", {"id": assessment_id})

    if not queue:
        yield _sse("error", {"message": "No progress queue found"})
        return

    while True:
        try:
            event = await asyncio.wait_for(queue.get(), timeout=60.0)
            yield _sse(event["type"], event["data"])
            if event["type"] in ("complete", "error"):
                break
        except asyncio.TimeoutError:
            if assessment and assessment.status == AssessmentStatus.COMPLETED:
                yield _sse("complete", {"id": assessment_id})
                break
            yield _sse("heartbeat", {"ts": datetime.utcnow().isoformat()})
        except Exception:
            break


def _sse(event_type: str, data: dict) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data)}\n\n"


async def _run_full_assessment(
    assessment_id: str,
    owner: str,
    repo: str,
    token: Optional[str],
):
    assessment = _assessments[assessment_id]
    queue = _progress_queues[assessment_id]

    async def progress_cb(message: str, progress: int, data: Optional[dict] = None):
        assessment.progress_log.append(message)
        await queue.put({
            "type": "progress",
            "data": {"message": message, "progress": progress, **(data or {})},
        })

    github = GitHubService(token=token)

    try:
        await progress_cb("Connecting to GitHub...", 5)

        repo_info = await github.get_repo_info(owner, repo)
        assessment.repo_name = repo_info.get("full_name", f"{owner}/{repo}")
        assessment.repo_description = repo_info.get("description", "")
        assessment.repo_language = repo_info.get("language", "Unknown")
        assessment.repo_stars = repo_info.get("stargazers_count", 0)

        default_branch = repo_info.get("default_branch", "HEAD")
        await progress_cb(f"Fetching repository files ({default_branch})...", 15)

        async def fetch_progress(msg, pct):
            await progress_cb(msg, pct)

        files = await github.fetch_repo_files(owner, repo, default_branch, fetch_progress)

        if not files:
            raise ValueError("No files found in repository or repository is empty.")

        await progress_cb(f"✓ Fetched {len(files)} files. Starting analysis...", 70)

        assessment = await run_assessment(assessment, files, progress_cb)
        _assessments[assessment_id] = assessment

        await queue.put({
            "type": "complete",
            "data": {
                "id": assessment_id,
                "overall_score": assessment.overall_score,
                "verdict": assessment.verdict.value if assessment.verdict else None,
            },
        })

    except Exception as e:
        assessment.status = AssessmentStatus.FAILED
        assessment.error = str(e)
        _assessments[assessment_id] = assessment
        await queue.put({
            "type": "error",
            "data": {"message": str(e), "id": assessment_id},
        })
    finally:
        await github.close()
