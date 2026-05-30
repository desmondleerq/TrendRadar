import re
import base64
import httpx
from typing import List, Optional, Tuple, Dict
from ..analyzers.base import RepoFile


SKIP_PATHS = {
    "node_modules", ".git", "vendor", "dist", "build", ".next",
    "__pycache__", ".pytest_cache", "coverage", ".nyc_output",
    "target", "bin", "obj", "venv", ".venv", "env", ".env_folder",
    "static/vendor", "public/vendor", "assets/vendor",
}

SKIP_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp",
    "mp4", "mp3", "wav", "avi", "mov", "pdf", "zip", "tar", "gz",
    "lock", "min.js", "min.css", "map", "woff", "woff2", "ttf", "eot",
    "pyc", "pyo", "class", "jar", "war", "exe", "dll", "so", "dylib",
}

MAX_FILES = 60
MAX_FILE_SIZE = 150_000
MAX_CONTENT_PER_FILE = 8_000


def parse_github_url(url: str) -> Tuple[Optional[str], Optional[str]]:
    patterns = [
        r'github\.com[/:]([^/\s]+)/([^/\s\.]+?)(?:\.git)?(?:/.*)?$',
        r'^([^/]+)/([^/\s\.]+)$',
    ]
    for p in patterns:
        m = re.search(p, url.strip())
        if m:
            return m.group(1), m.group(2)
    return None, None


class GitHubService:
    BASE_URL = "https://api.github.com"

    def __init__(self, token: Optional[str] = None):
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "VibeCheck-Production-Assessor/1.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.AsyncClient(headers=headers, timeout=30.0)

    async def get_repo_info(self, owner: str, repo: str) -> Dict:
        r = await self.client.get(f"{self.BASE_URL}/repos/{owner}/{repo}")
        r.raise_for_status()
        return r.json()

    async def get_file_tree(self, owner: str, repo: str, branch: str = "HEAD") -> List[Dict]:
        r = await self.client.get(
            f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees/{branch}",
            params={"recursive": "1"},
        )
        r.raise_for_status()
        data = r.json()
        return [item for item in data.get("tree", []) if item.get("type") == "blob"]

    async def get_file_content(self, owner: str, repo: str, path: str) -> Optional[str]:
        try:
            r = await self.client.get(f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{path}")
            r.raise_for_status()
            data = r.json()
            if data.get("encoding") == "base64":
                content = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
                return content[:MAX_CONTENT_PER_FILE]
        except Exception:
            return None
        return None

    async def fetch_repo_files(
        self,
        owner: str,
        repo: str,
        branch: str = "HEAD",
        progress_cb=None,
    ) -> List[RepoFile]:
        tree = await self.get_file_tree(owner, repo, branch)

        def should_skip(path: str) -> bool:
            parts = path.split("/")
            if any(part in SKIP_PATHS for part in parts):
                return True
            ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
            if ext in SKIP_EXTENSIONS:
                return True
            if any(path.endswith(f".{e}") for e in SKIP_EXTENSIONS):
                return True
            return False

        def priority_score(item: Dict) -> int:
            path = item["path"]
            name = path.rsplit("/", 1)[-1].lower()
            score = 0
            if name in ("main.py", "app.py", "server.py", "index.js", "index.ts", "app.js"):
                score += 100
            if name in ("requirements.txt", "package.json", "pyproject.toml", "go.mod"):
                score += 90
            if name in ("dockerfile", "docker-compose.yml", ".env.example", ".gitignore"):
                score += 80
            if ".github/workflows" in path or "gitlab-ci" in path:
                score += 85
            if "test" in path.lower() or "spec" in path.lower():
                score += 60
            if name.endswith((".py", ".js", ".ts", ".jsx", ".tsx")):
                score += 50
            if name in ("readme.md", "readme.txt", "changelog.md", "license"):
                score += 70
            if name in (".env", ".env.local", ".env.production"):
                score += 95
            return score

        valid = [
            item for item in tree
            if not should_skip(item["path"]) and (item.get("size") or 0) < MAX_FILE_SIZE
        ]
        prioritized = sorted(valid, key=priority_score, reverse=True)[:MAX_FILES]

        files = []
        total = len(prioritized)
        for i, item in enumerate(prioritized):
            if progress_cb:
                await progress_cb(f"Fetching {item['path']}", int(20 + (i / total * 50)))

            content = await self.get_file_content(owner, repo, item["path"])
            if content is not None:
                files.append(RepoFile(
                    path=item["path"],
                    content=content,
                    size=item.get("size", 0),
                ))

        return files

    async def close(self):
        await self.client.aclose()
