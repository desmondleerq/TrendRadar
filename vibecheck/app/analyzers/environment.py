import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class EnvironmentAnalyzer(BaseAnalyzer):
    key = "environment"
    name = "Environment & Config"
    weight = 0.08
    icon = "⚙️"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        all_content = " ".join(f.content for f in files)
        config_files = [f for f in files if f.name in (
            ".env.example", ".env.template", "config.py", "settings.py",
            "config.js", "config.ts", "settings.js", "app.config.js"
        )]

        self._check_env_example(files)
        self._check_env_usage(files)
        self._check_hardcoded_config(files)
        self._check_env_validation(files, all_content)
        self._check_config_management(files, all_content)
        self._check_secrets_management(all_content)

        score = self._score
        if score >= 80:
            summary = "Good environment configuration practices with proper secret management."
        elif score >= 60:
            summary = "Environment config partially set up. Some improvements needed for production."
        else:
            summary = "Environment configuration has significant issues. Risk of config drift and secret exposure."

        return self.build_result(summary)

    def _check_env_example(self, files: List[RepoFile]):
        has_env_file = any(f.name in (".env", ".env.local") for f in files)
        has_env_example = any(f.name in (".env.example", ".env.template", ".env.sample") for f in files)

        if not has_env_example:
            self.add_finding(
                Severity.MEDIUM,
                "No .env.example File",
                "No .env.example or .env.template found. New developers don't know what env variables are needed.",
                "Create .env.example with all required variables (with placeholder values, not real secrets).",
                deduct=6,
            )

    def _check_env_usage(self, files: List[RepoFile]):
        code_files = [f for f in files if f.ext in {"py", "js", "ts", "jsx", "tsx"}]
        uses_env = False

        env_patterns = [
            r'os\.environ',
            r'os\.getenv',
            r'process\.env\.',
            r'dotenv',
            r'from\s+decouple',
            r'from\s+pydantic_settings',
        ]
        for f in code_files:
            if any(re.search(p, f.content) for p in env_patterns):
                uses_env = True
                break

        all_code = " ".join(f.content for f in code_files)
        has_hardcoded_urls = bool(re.search(
            r'(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0):\d{4,5}',
            all_code
        ))

        if not uses_env and code_files:
            self.add_finding(
                Severity.HIGH,
                "No Environment Variable Usage",
                "No `os.environ`, `process.env`, or dotenv usage detected. Configuration may be hardcoded.",
                "Use environment variables for all configuration: API keys, DB URLs, ports, feature flags.",
                deduct=15,
            )

        if has_hardcoded_urls:
            self.add_finding(
                Severity.MEDIUM,
                "Hardcoded localhost URLs",
                "localhost/127.0.0.1 URLs found in code. These won't work in production environments.",
                "Replace hardcoded URLs with environment variables: `os.getenv('API_BASE_URL', 'http://localhost:8080')`",
                deduct=6,
            )

    def _check_hardcoded_config(self, files: List[RepoFile]):
        code_files = [f for f in files if f.ext in {"py", "js", "ts"}]

        patterns = [
            (r'(?i)(host|server|endpoint)\s*=\s*["\']https?://[^"\']+["\']', "Hardcoded Server URL"),
            (r'port\s*=\s*(?!3000|8000|8080|5000|4000)\d{4}', "Hardcoded Non-Standard Port"),
            (r'(?i)(bucket|bucket_name)\s*=\s*["\'][^"\']{3,}["\']', "Hardcoded Storage Bucket Name"),
            (r'(?i)(region)\s*=\s*["\'](?:us-east|eu-west|ap-southeast)[^"\']*["\']', "Hardcoded Cloud Region"),
        ]

        seen = set()
        for pattern, title in patterns:
            matches = self.search_pattern(code_files, pattern)
            for file, line_no, snippet in matches[:2]:
                key = f"{title}:{file.path}"
                if key not in seen:
                    seen.add(key)
                    self.add_finding(
                        Severity.MEDIUM, title,
                        f"Configuration value appears hardcoded in `{file.path}` at line {line_no}.",
                        "Move to environment variables. Different environments need different values.",
                        file.path, line_no, snippet, 5,
                    )

    def _check_env_validation(self, files: List[RepoFile], all_content: str):
        validation_patterns = [
            "pydantic_settings", "BaseSettings", "environ.Env",
            "decouple.config", "environ.required",
            "process.env.*required", "required.*process.env",
        ]
        has_validation = any(p in all_content for p in validation_patterns)

        has_env_usage = "os.environ" in all_content or "process.env" in all_content

        if has_env_usage and not has_validation:
            self.add_finding(
                Severity.MEDIUM,
                "No Startup Environment Validation",
                "Environment variables are used but no validation on startup. Missing vars will cause runtime errors.",
                "Validate all required env vars at startup. Use pydantic-settings (Python) or envalid (Node.js).",
                deduct=7,
            )

    def _check_config_management(self, files: List[RepoFile], all_content: str):
        has_config_file = any(
            f.name in ("config.yaml", "config.json", "config.toml", "settings.yaml", "app.yaml")
            for f in files
        )
        multiple_envs = bool(re.search(
            r'(?i)(config\.prod|config\.staging|settings\.prod|\.env\.production|\.env\.staging)',
            " ".join(f.path for f in files)
        ))

        if not has_config_file and not multiple_envs:
            self.add_finding(
                Severity.LOW,
                "No Explicit Configuration Files",
                "No dedicated config file or multi-environment setup detected.",
                "Consider using config files (config.yaml) or environment-specific settings modules.",
                deduct=3,
            )

    def _check_secrets_management(self, all_content: str):
        secrets_managers = [
            "boto3.*secretsmanager", "aws_secretsmanager", "vault",
            "hashicorp", "doppler", "1password.*sdk", "azure.*keyvault",
            "google.*secretmanager", "infisical"
        ]
        has_secrets_mgr = any(re.search(p, all_content, re.IGNORECASE) for p in secrets_managers)
        has_cloud_deploy = bool(re.search(r'(?i)(aws|azure|gcp|heroku|vercel|k8s|kubernetes)', all_content))

        if has_cloud_deploy and not has_secrets_mgr:
            self.add_finding(
                Severity.LOW,
                "No Secrets Management Service",
                "Cloud deployment detected but no secrets manager (AWS Secrets Manager, HashiCorp Vault, etc.) integrated.",
                "Use a dedicated secrets manager for production credentials instead of plain environment variables.",
                deduct=3,
            )
