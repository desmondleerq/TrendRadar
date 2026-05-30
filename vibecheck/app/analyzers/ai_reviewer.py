import os
import re
import json
from typing import List, Optional, Dict, Any
from anthropic import AsyncAnthropic
from .base import RepoFile
from ..models.schemas import Assessment, VibeCodeIndicator


SYSTEM_PROMPT = """You are VibeCheck AI — an elite senior software engineer specializing in production readiness assessment.

Your expertise: identifying patterns that distinguish production-ready code from "vibe-coded" apps (apps built rapidly with AI assistance, often lacking robustness, testing, observability, and security).

Vibe-coding anti-patterns you know well:
- Happy-path-only code with no error handling
- Copy-pasted AI code without understanding
- No tests because "it works locally"
- Hardcoded everything (URLs, credentials, config)
- Missing auth/authz on sensitive routes
- Monolithic structures with no separation of concerns
- AI-generated comments that don't match code
- Prototype-quality code shipped as production
- No consideration for scale, monitoring, or failure modes

Provide brutal honesty balanced with actionable guidance. Be specific, not generic."""


VIBE_INDICATORS = [
    (r'(?i)#\s*(todo|fixme|hack|xxx):', "TODOs/FIXMEs in production code", "medium"),
    (r'(?i)(chatgpt|claude|copilot|gpt-4|ai.generated)', "AI tool references in code", "low"),
    (r'print\s*\(.*\)|console\.log\s*\(', "Debug print statements", "medium"),
    (r'except\s*:\s*$|catch\s*\(\s*\)\s*\{', "Bare exception handlers", "high"),
    (r'(?i)password\s*=\s*["\'][^"\']+["\']|api_key\s*=\s*["\'][^"\']+["\']', "Hardcoded secrets", "critical"),
    (r'(?i)(temp|tmp|test|demo|sample)\s*(key|token|password|secret)\s*=', "Test/demo credentials in code", "critical"),
    (r'(?i)#\s*(not sure|maybe|might work|i think|probably)', "Uncertain/guessed implementations", "high"),
    (r'(?i)just\s+(works?|tested|tried)|quick\s+(fix|hack|solution)', "Quick-fix comments", "medium"),
    (r'time\.sleep\s*\(\d+\)|await.*sleep.*\d{3,}', "Arbitrary sleep/delays", "medium"),
    (r'(?i)disable.*auth|skip.*auth|bypass.*auth', "Disabled authentication", "critical"),
]


class AIReviewer:
    def __init__(self):
        self.client = AsyncAnthropic()

    async def review(self, assessment: Assessment, files: List[RepoFile]) -> Dict[str, Any]:
        vibe_indicators = self._scan_vibe_indicators(files)

        key_files = self._select_key_files(files)
        file_tree = self._build_file_tree(files)

        static_summary = self._build_static_summary(assessment)

        prompt = self._build_prompt(
            assessment.repo_name or "Unknown Repo",
            file_tree,
            key_files,
            static_summary,
            vibe_indicators,
        )

        try:
            response = await self.client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=2048,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            raw = response.content[0].text
            result = self._parse_response(raw)
            result["vibe_indicators"] = vibe_indicators
            return result
        except Exception as e:
            return {
                "summary": f"AI analysis unavailable: {str(e)}. Static analysis results above are based on rule-based checks.",
                "key_risks": ["AI analysis failed — review static findings manually"],
                "quick_wins": ["Fix critical and high severity findings first"],
                "verdict_reasoning": "Based on static analysis only.",
                "vibe_indicators": vibe_indicators,
            }

    def _scan_vibe_indicators(self, files: List[RepoFile]) -> List[VibeCodeIndicator]:
        indicators = []
        code_files = [f for f in files if f.ext in {"py", "js", "ts", "jsx", "tsx"}]

        for pattern, description, severity in VIBE_INDICATORS:
            count = 0
            for f in code_files:
                matches = re.findall(pattern, f.content, re.MULTILINE)
                count += len(matches)
            if count > 0:
                indicators.append(VibeCodeIndicator(
                    pattern=description,
                    severity=severity,
                    description=f"Found {count} instance(s) of: {description}",
                    count=count,
                ))
        return indicators

    def _select_key_files(self, files: List[RepoFile], max_chars: int = 12000) -> str:
        priority_patterns = [
            r'main\.(py|js|ts)$', r'app\.(py|js|ts)$', r'index\.(js|ts)$',
            r'server\.(py|js|ts)$', r'requirements\.txt$', r'package\.json$',
            r'routes?\.(py|js|ts)$', r'models?\.(py|js|ts)$', r'config\.(py|js|ts|yaml)$',
            r'Dockerfile$', r'docker-compose\.yml$', r'\.github/workflows/',
        ]

        selected = []
        chars_used = 0

        for pattern in priority_patterns:
            for f in files:
                if re.search(pattern, f.path, re.IGNORECASE) and f.content:
                    content_preview = f.content[:2000]
                    if chars_used + len(content_preview) < max_chars:
                        selected.append(f"### {f.path}\n```\n{content_preview}\n```")
                        chars_used += len(content_preview)

        for f in sorted(files, key=lambda x: len(x.content), reverse=True)[:5]:
            if f.content and chars_used + len(f.content[:1000]) < max_chars:
                is_dup = any(f.path in s for s in selected)
                if not is_dup:
                    selected.append(f"### {f.path}\n```\n{f.content[:1000]}\n```")
                    chars_used += min(1000, len(f.content))

        return "\n\n".join(selected) if selected else "No key files available for review."

    def _build_file_tree(self, files: List[RepoFile]) -> str:
        paths = sorted(f.path for f in files if not f.path.startswith(".git"))[:80]
        return "\n".join(f"  {p}" for p in paths)

    def _build_static_summary(self, assessment: Assessment) -> str:
        lines = []
        for dim in assessment.dimensions:
            critical = sum(1 for f in dim.findings if f.severity.value == "critical")
            high = sum(1 for f in dim.findings if f.severity.value == "high")
            lines.append(
                f"- {dim.name}: {dim.score:.0f}/100 "
                f"({critical} critical, {high} high severity findings)"
            )
        return "\n".join(lines) if lines else "No static analysis results available."

    def _build_prompt(self, repo_name: str, file_tree: str, key_files: str,
                      static_summary: str, vibe_indicators: List[VibeCodeIndicator]) -> str:
        vibe_list = "\n".join(
            f"- [{v.severity.upper()}] {v.pattern}: {v.count} instance(s)"
            for v in vibe_indicators
        ) or "No vibe-coding indicators detected."

        return f"""## Production Readiness Assessment: {repo_name}

### Repository File Tree
```
{file_tree}
```

### Static Analysis Results (Rule-Based)
{static_summary}

### Vibe-Coding Indicators Detected
{vibe_list}

### Key File Contents
{key_files}

---

Based on this analysis, provide a production readiness assessment in the following JSON format:

```json
{{
  "summary": "2-3 sentence executive summary of production readiness. Be specific about what the biggest risks are.",
  "key_risks": [
    "Specific risk 1 with concrete impact",
    "Specific risk 2 with concrete impact",
    "Specific risk 3 with concrete impact",
    "Specific risk 4 with concrete impact",
    "Specific risk 5 with concrete impact"
  ],
  "quick_wins": [
    "Specific actionable fix 1 that can be done quickly",
    "Specific actionable fix 2",
    "Specific actionable fix 3",
    "Specific actionable fix 4",
    "Specific actionable fix 5"
  ],
  "verdict_reasoning": "1-2 sentences explaining the overall verdict and what must change before production.",
  "vibe_score": 0-100,
  "architecture_notes": "Brief assessment of the architecture and its suitability for production."
}}
```

Be specific, reference actual files and patterns you see. Don't be generic. Focus on what will actually break in production."""

    def _parse_response(self, raw: str) -> Dict[str, Any]:
        json_match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', raw, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass

        try:
            start = raw.index("{")
            end = raw.rindex("}") + 1
            return json.loads(raw[start:end])
        except (ValueError, json.JSONDecodeError):
            pass

        return {
            "summary": raw[:500] if raw else "Analysis complete. Review static findings above.",
            "key_risks": ["Review critical and high severity findings for the top risks"],
            "quick_wins": ["Address all CRITICAL findings first, then HIGH severity items"],
            "verdict_reasoning": "See static analysis results for detailed findings.",
            "vibe_score": 50,
            "architecture_notes": "Manual review recommended.",
        }
