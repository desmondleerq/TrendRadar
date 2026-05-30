import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class SecurityAnalyzer(BaseAnalyzer):
    key = "security"
    name = "Security"
    weight = 0.20
    icon = "🔐"

    SECRET_PATTERNS = [
        (r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{6,}["\']', "Hardcoded Password", Severity.CRITICAL, 22),
        (r'(?i)(secret_key|secret)\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded Secret Key", Severity.CRITICAL, 22),
        (r'(?i)(api_key|apikey|api-key)\s*=\s*["\'][A-Za-z0-9_\-]{16,}["\']', "Hardcoded API Key", Severity.CRITICAL, 22),
        (r'(?i)(token|access_token|auth_token)\s*=\s*["\'][A-Za-z0-9_\-\.]{20,}["\']', "Hardcoded Token", Severity.CRITICAL, 20),
        (r'(?i)(aws_access_key|aws_secret)\s*=\s*["\'][^"\']{16,}["\']', "Hardcoded AWS Credentials", Severity.CRITICAL, 25),
        (r'AKIA[0-9A-Z]{16}', "AWS Access Key ID Exposed", Severity.CRITICAL, 25),
        (r'(?i)private_key\s*=\s*["\']-----BEGIN', "Hardcoded Private Key", Severity.CRITICAL, 25),
        (r'(?i)database_url\s*=\s*["\'][^"\']{10,}["\']', "Hardcoded Database URL", Severity.HIGH, 12),
        (r'(?i)mongodb\+srv://[^"\']+:[^"\']+@', "Hardcoded MongoDB Connection String", Severity.CRITICAL, 22),
        (r'(?i)postgres(?:ql)?://[^:]+:[^@]+@', "Hardcoded Postgres Credentials", Severity.CRITICAL, 22),
    ]

    INJECTION_PATTERNS = [
        (r'(?i)execute\s*\(\s*[f"\'].*\+|execute\s*\(\s*f"', "Potential SQL Injection via String Format", Severity.CRITICAL, 22),
        (r'(?i)cursor\.execute\s*\(\s*["\'].*%s.*["\'].*%.*\)', "SQL via % formatting (parameterize)", Severity.HIGH, 12),
        (r'(?i)os\.system\s*\(.*(?:request|input|form|param)', "Command Injection Risk", Severity.CRITICAL, 22),
        (r'(?i)subprocess\.(run|call|Popen)\s*\(.*(?:request|input|form|param)', "Command Injection via subprocess", Severity.CRITICAL, 22),
        (r'(?i)eval\s*\(.*(?:request|input|body|query)', "Eval on User Input", Severity.CRITICAL, 25),
        (r'(?i)exec\s*\(.*(?:request|input|body|query)', "Exec on User Input", Severity.CRITICAL, 25),
        (r'innerHTML\s*=\s*.*(?:user|input|param|query)', "XSS via innerHTML", Severity.HIGH, 12),
        (r'document\.write\s*\(.*(?:user|input|param)', "XSS via document.write", Severity.HIGH, 12),
    ]

    INSECURE_PATTERNS = [
        (r'(?i)debug\s*=\s*True', "Debug Mode Enabled", Severity.HIGH, 10),
        (r'(?i)verify\s*=\s*False', "SSL Verification Disabled", Severity.HIGH, 10),
        (r'(?i)allow_origins\s*=\s*\[?\s*["\'\*]', "Wildcard CORS Origins", Severity.MEDIUM, 5),
        (r'(?i)random\.random\(\)|random\.randint\(|Math\.random\(\)', "Insecure Random for Security", Severity.MEDIUM, 5),
        (r'(?i)md5\s*\(|hashlib\.md5\(', "Weak Hashing (MD5)", Severity.MEDIUM, 5),
        (r'(?i)sha1\s*\(|hashlib\.sha1\(', "Weak Hashing (SHA1)", Severity.LOW, 2),
        (r'(?i)pickle\.loads?\s*\(', "Unsafe Deserialization (pickle)", Severity.HIGH, 10),
        (r'(?i)yaml\.load\s*\([^,)]+\)', "Unsafe YAML Load", Severity.HIGH, 8),
        (r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)', "HTTP Endpoint (not HTTPS)", Severity.MEDIUM, 4),
        (r'(?i)allow_all_origins\s*=\s*True', "All Origins Allowed", Severity.MEDIUM, 5),
    ]

    AUTH_SKIP_PATTERNS = [
        r'@app\.route.*\ndef\s+\w+',
        r'@router\.(get|post|put|delete|patch)\s*\([^)]*\)\s*\ndef\s',
    ]

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        code_exts = {"py", "js", "ts", "jsx", "tsx", "php", "rb", "go", "java", "cs", "env"}
        code_files = [f for f in files if f.ext in code_exts and f.content]

        seen_issues: set = set()
        secret_count = 0
        injection_count = 0

        for pattern, title, severity, deduct in self.SECRET_PATTERNS:
            matches = self.search_pattern(code_files, pattern)
            for file, line_no, snippet in matches[:3]:
                key = f"{title}:{file.path}"
                if key not in seen_issues:
                    seen_issues.add(key)
                    secret_count += 1
                    safe_snippet = re.sub(r'=\s*["\'][^"\']{4,}["\']', '= "***REDACTED***"', snippet)
                    self.add_finding(
                        severity, title,
                        f"Potential secret found in `{file.path}` at line {line_no}.",
                        "Move this value to environment variables or a secrets manager. Never commit credentials.",
                        file.path, line_no, safe_snippet, deduct,
                    )

        for pattern, title, severity, deduct in self.INJECTION_PATTERNS:
            matches = self.search_pattern(code_files, pattern)
            for file, line_no, snippet in matches[:3]:
                key = f"{title}:{file.path}:{line_no}"
                if key not in seen_issues:
                    seen_issues.add(key)
                    injection_count += 1
                    self.add_finding(
                        severity, title,
                        f"Potential injection vulnerability in `{file.path}` at line {line_no}.",
                        "Use parameterized queries, input sanitization, and avoid passing user data to system calls.",
                        file.path, line_no, snippet, deduct,
                    )

        for pattern, title, severity, deduct in self.INSECURE_PATTERNS:
            matches = self.search_pattern(code_files, pattern)
            for file, line_no, snippet in matches[:2]:
                key = f"{title}:{file.path}"
                if key not in seen_issues:
                    seen_issues.add(key)
                    self.add_finding(
                        severity, title,
                        f"Insecure pattern detected in `{file.path}` at line {line_no}.",
                        self._insecure_recommendation(title),
                        file.path, line_no, snippet, deduct,
                    )

        env_files = [f for f in files if f.name in (".env", ".env.local", ".env.production")]
        for f in env_files:
            self.add_finding(
                Severity.CRITICAL,
                ".env File Committed to Repository",
                f"The file `{f.path}` containing environment variables is committed to the repository.",
                "Add .env files to .gitignore immediately. Rotate any exposed secrets. Use .env.example for templates.",
                f.path, deduct=25,
            )

        gitignore_files = [f for f in files if f.name == ".gitignore"]
        if not gitignore_files:
            self.add_finding(
                Severity.HIGH,
                "No .gitignore File",
                "No .gitignore file found. Sensitive files (.env, secrets, keys) may be committed accidentally.",
                "Add a comprehensive .gitignore file to prevent committing sensitive files.",
                deduct=8,
            )
        elif gitignore_files:
            content = gitignore_files[0].content
            if ".env" not in content:
                self.add_finding(
                    Severity.HIGH,
                    ".env Not in .gitignore",
                    "The .gitignore file does not exclude .env files, risking credential exposure.",
                    "Add '.env' and '.env.*' entries to your .gitignore file.",
                    gitignore_files[0].path, deduct=8,
                )

        critical = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)

        if not self.findings:
            summary = "No obvious security issues detected in the analyzed files."
        elif critical > 0:
            summary = f"CRITICAL: {critical} critical security issue(s) found including potential secrets or injection vulnerabilities. Immediate action required before any deployment."
        elif high > 0:
            summary = f"Security concerns detected: {high} high-severity issue(s) need addressing before production."
        else:
            summary = f"{len(self.findings)} minor security issue(s) found. Review and address before production."

        return self.build_result(summary)

    def _insecure_recommendation(self, title: str) -> str:
        recs = {
            "Debug Mode Enabled": "Set DEBUG=False in production. Use environment variables to control debug mode.",
            "SSL Verification Disabled": "Never disable SSL verification in production. Fix the SSL certificate instead.",
            "Wildcard CORS Origins": "Restrict CORS to specific, trusted origins for production.",
            "Insecure Random for Security": "Use secrets.token_bytes() or os.urandom() for security-sensitive operations.",
            "Weak Hashing (MD5)": "Use bcrypt, argon2, or SHA-256+ for password hashing.",
            "Weak Hashing (SHA1)": "Use SHA-256 or stronger for any security-relevant hashing.",
            "Unsafe Deserialization (pickle)": "Avoid pickle for untrusted data. Use JSON or a safe serialization format.",
            "Unsafe YAML Load": "Use yaml.safe_load() instead of yaml.load() to prevent code execution.",
            "HTTP Endpoint (not HTTPS)": "Use HTTPS for all external API calls to prevent man-in-the-middle attacks.",
        }
        return recs.get(title, "Review and address this security concern before deploying to production.")
