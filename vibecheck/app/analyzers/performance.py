import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class PerformanceAnalyzer(BaseAnalyzer):
    key = "performance"
    name = "Performance"
    weight = 0.06
    icon = "⚡"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        py_files = self.get_files_by_ext(files, ["py"])
        js_files = self.get_files_by_ext(files, ["js", "ts", "jsx", "tsx"])
        all_code = py_files + js_files

        self._check_n_plus_one(py_files, js_files)
        self._check_blocking_operations(py_files, js_files)
        self._check_caching(all_code)
        self._check_pagination(all_code)
        self._check_synchronous_in_async(py_files)
        self._check_database_patterns(all_code)

        score = self._score
        if score >= 80:
            summary = "No major performance anti-patterns detected."
        elif score >= 60:
            summary = "Some performance concerns found that could impact production scalability."
        else:
            summary = "Multiple performance issues detected. These will cause problems at scale."

        return self.build_result(summary)

    def _check_n_plus_one(self, py_files, js_files):
        for f in py_files:
            in_loop = False
            loop_line = None
            for i, line in enumerate(f.lines, 1):
                if re.search(r'^\s*for\s+\w|^\s*while\s+', line):
                    in_loop = True
                    loop_line = i
                if in_loop:
                    if re.search(r'\.filter\(|\.get\(|\.all\(|\.query\(|db\.execute|cursor\.execute', line):
                        self.add_finding(
                            Severity.HIGH,
                            "Potential N+1 Query in Loop",
                            f"Database query inside a loop in `{f.path}` at line {i}. This causes N+1 queries.",
                            "Use select_related(), prefetch_related() (Django) or JOIN queries. Load data before the loop.",
                            f.path, i, line.strip(), 10,
                        )
                        in_loop = False
                    if not line.strip() or re.search(r'^\s{0,4}[^\s]', line) and i > loop_line + 1:
                        in_loop = False

        for f in js_files:
            in_loop = False
            for i, line in enumerate(f.lines, 1):
                if re.search(r'for\s*\(|\.forEach\s*\(|\.map\s*\(|while\s*\(', line):
                    in_loop = True
                if in_loop and re.search(r'await\s+.*\.(find|findOne|query|execute|fetch)', line):
                    self.add_finding(
                        Severity.HIGH,
                        "Potential N+1 Query in Async Loop",
                        f"Async DB call inside loop in `{f.path}` at line {i}.",
                        "Use Promise.all() with pre-fetched data or batch queries instead.",
                        f.path, i, line.strip(), 10,
                    )
                    in_loop = False

    def _check_blocking_operations(self, py_files, js_files):
        for f in py_files:
            for i, line in enumerate(f.lines, 1):
                if re.search(r'time\.sleep\s*\(|requests\.(get|post|put)\s*\(', line):
                    if re.search(r'async\s+def', "\n".join(f.lines[max(0, i-20):i])):
                        self.add_finding(
                            Severity.HIGH,
                            "Blocking I/O in Async Function",
                            f"Synchronous call in async context in `{f.path}` at line {i}. Blocks the event loop.",
                            "Use `httpx.AsyncClient`, `asyncio.sleep()`, or run in a thread executor.",
                            f.path, i, line.strip(), 8,
                        )

    def _check_caching(self, files):
        all_content = " ".join(f.content for f in files)
        has_cache = bool(re.search(
            r'(?i)(redis|memcached|lru_cache|@cache|cache\.get|cache\.set|functools\.cache'
            r'|@cached|cacheable|node-cache|ioredis)',
            all_content
        ))
        has_expensive_ops = bool(re.search(
            r'(?i)(fetch.*api|requests\.(get|post)|http\.get|axios\.(get|post))',
            all_content
        ))

        if has_expensive_ops and not has_cache:
            self.add_finding(
                Severity.MEDIUM,
                "No Caching Layer Detected",
                "External API calls detected without any caching. Every request hits external services, adding latency.",
                "Add caching with Redis or in-memory cache for repeated external calls and expensive computations.",
                deduct=6,
            )

    def _check_pagination(self, files):
        for f in files:
            for i, line in enumerate(f.lines, 1):
                if re.search(r'\.all\(\)|\.find\(\)|findAll|SELECT \*', line, re.IGNORECASE):
                    if not re.search(r'(?i)(limit|paginate|page_size|per_page|take|skip|offset)', line):
                        context = "\n".join(f.lines[max(0, i-3):i+3])
                        if not re.search(r'(?i)(limit|paginate|page_size|count\(\))', context):
                            self.add_finding(
                                Severity.MEDIUM,
                                "Unbounded Database Query (No Pagination)",
                                f"Query without LIMIT/pagination in `{f.path}` at line {i}. Will return all rows.",
                                "Add pagination: LIMIT/OFFSET, cursor pagination, or page-size parameters.",
                                f.path, i, line.strip(), 5,
                            )
                            break

    def _check_synchronous_in_async(self, py_files):
        for f in py_files:
            in_async = False
            for i, line in enumerate(f.lines, 1):
                if re.search(r'^\s*async def\s', line):
                    in_async = True
                if in_async and re.search(r'open\s*\(|time\.sleep|subprocess\.(run|call)', line):
                    if "await" not in line:
                        self.add_finding(
                            Severity.MEDIUM,
                            "Synchronous File/Sleep in Async Function",
                            f"Blocking call in async function in `{f.path}` at line {i}.",
                            "Use `aiofiles.open()` and `asyncio.sleep()` in async contexts.",
                            f.path, i, line.strip(), 5,
                        )

    def _check_database_patterns(self, files):
        all_content = " ".join(f.content for f in files)
        has_db = bool(re.search(r'(?i)(sqlalchemy|django|mongoose|sequelize|prisma|typeorm|knex)', all_content))
        has_pool = bool(re.search(r'(?i)(pool|connection_pool|max_connections|poolSize)', all_content))

        if has_db and not has_pool:
            self.add_finding(
                Severity.MEDIUM,
                "No Database Connection Pooling Configured",
                "Database ORM detected but no connection pooling configuration found.",
                "Configure connection pooling to handle concurrent requests efficiently.",
                deduct=5,
            )
