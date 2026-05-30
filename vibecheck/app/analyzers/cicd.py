import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class CICDAnalyzer(BaseAnalyzer):
    key = "cicd"
    name = "CI/CD & DevOps"
    weight = 0.08
    icon = "🚀"

    CI_PATTERNS = [
        r'\.github/workflows/',
        r'\.gitlab-ci\.yml',
        r'\.circleci/config\.yml',
        r'Jenkinsfile',
        r'\.travis\.yml',
        r'bitbucket-pipelines\.yml',
        r'azure-pipelines\.yml',
        r'\.drone\.yml',
        r'cloudbuild\.yaml',
        r'buildspec\.yml',
        r'\.semaphore/',
        r'render\.yaml',
    ]

    DEPLOY_PATTERNS = [
        r'Dockerfile',
        r'docker-compose\.yml',
        r'k8s/', r'kubernetes/',
        r'helm/',
        r'\.render\.yaml',
        r'fly\.toml',
        r'railway\.json',
        r'vercel\.json',
        r'netlify\.toml',
        r'app\.yaml',
        r'serverless\.yml',
        r'Procfile',
        r'\.platform/',
    ]

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        has_ci = self.file_exists(files, self.CI_PATTERNS)
        has_deploy = self.file_exists(files, self.DEPLOY_PATTERNS)
        ci_files = [f for f in files if any(re.search(p, f.path, re.IGNORECASE) for p in self.CI_PATTERNS)]

        if not has_ci:
            self.add_finding(
                Severity.CRITICAL,
                "No CI/CD Pipeline Configuration",
                "No continuous integration/deployment configuration found. Manual deployments are error-prone and unreliable.",
                "Set up GitHub Actions, GitLab CI, or CircleCI. Automate testing and deployment from day one.",
                deduct=35,
            )
        else:
            self._analyze_ci_config(ci_files)

        if not has_deploy:
            self.add_finding(
                Severity.HIGH,
                "No Deployment Configuration",
                "No Dockerfile, Kubernetes configs, or platform deployment files found.",
                "Add deployment config: Dockerfile, docker-compose.yml, or platform-specific configs (Heroku, Vercel, etc.).",
                deduct=12,
            )
        else:
            self._analyze_docker(files)

        self._check_environments(files)
        self._check_ci_secrets(ci_files)

        score = self._score
        if score >= 80:
            summary = "Strong CI/CD setup with automated testing and deployment pipelines."
        elif score >= 60:
            summary = "Basic CI/CD present but missing components for reliable production deployment."
        elif has_ci:
            summary = "CI/CD configuration exists but has significant gaps. Production deployments are risky."
        else:
            summary = "No CI/CD pipeline. This project relies on manual deployments — a major production risk."

        return self.build_result(summary)

    def _analyze_ci_config(self, ci_files: List[RepoFile]):
        all_ci_content = " ".join(f.content for f in ci_files)

        has_test_step = bool(re.search(
            r'(?i)(pytest|npm test|npm run test|go test|rspec|jest|vitest|phpunit|mvn test)',
            all_ci_content
        ))
        has_lint_step = bool(re.search(
            r'(?i)(flake8|pylint|eslint|tslint|rubocop|golangci|ruff|black|prettier)',
            all_ci_content
        ))
        has_build_step = bool(re.search(
            r'(?i)(npm run build|pip install|go build|mvn package|gradle build|docker build)',
            all_ci_content
        ))
        has_deploy_step = bool(re.search(
            r'(?i)(deploy|publish|release|push.*docker|kubectl apply|heroku|vercel|netlify)',
            all_ci_content
        ))

        if not has_test_step:
            self.add_finding(
                Severity.HIGH,
                "CI Pipeline Missing Test Step",
                "CI configuration found but no test execution step detected. CI without tests is just a build pipeline.",
                "Add test execution to your CI pipeline. Every PR should run all tests.",
                deduct=12,
            )

        if not has_build_step:
            self.add_finding(
                Severity.MEDIUM,
                "CI Pipeline Missing Build Step",
                "No build/install step detected in CI configuration.",
                "Add dependency installation and build steps to ensure reproducible builds.",
                deduct=5,
            )

        if not has_deploy_step:
            self.add_finding(
                Severity.LOW,
                "No Automated Deployment in CI",
                "CI runs but doesn't automate deployment. Manual deployments introduce human error.",
                "Add automated deployment to staging/production in your CI pipeline.",
                deduct=3,
            )

    def _analyze_docker(self, files: List[RepoFile]):
        dockerfiles = [f for f in files if f.name == "Dockerfile"]
        if not dockerfiles:
            return

        df = dockerfiles[0]
        content = df.content

        if "FROM ubuntu" in content or "FROM debian" in content:
            if "slim" not in content and "alpine" not in content:
                self.add_finding(
                    Severity.LOW,
                    "Large Docker Base Image",
                    "Using a full Ubuntu/Debian base image. These are large and contain unnecessary packages.",
                    "Use slim or alpine variants: `FROM python:3.11-slim` or `FROM node:20-alpine`.",
                    df.path, deduct=2,
                )

        if "USER root" in content and content.count("USER") < 2:
            self.add_finding(
                Severity.MEDIUM,
                "Docker Container Runs as Root",
                "No non-root USER directive found. Containers running as root are a security risk.",
                "Add `RUN addgroup -S app && adduser -S app` and `USER app` before CMD/ENTRYPOINT.",
                df.path, deduct=5,
            )

        if "COPY . ." in content or "ADD . ." in content:
            dockerignore = any(f.name == ".dockerignore" for f in files)
            if not dockerignore:
                self.add_finding(
                    Severity.MEDIUM,
                    "No .dockerignore File",
                    "Copying entire directory into Docker image without .dockerignore. Node_modules, .env, tests may be included.",
                    "Add .dockerignore to exclude: node_modules, .env, tests, .git, __pycache__.",
                    df.path, deduct=5,
                )

        if "HEALTHCHECK" not in content:
            self.add_finding(
                Severity.LOW,
                "No Docker HEALTHCHECK",
                "No HEALTHCHECK instruction in Dockerfile. Container orchestrators can't detect unhealthy containers.",
                "Add `HEALTHCHECK CMD curl -f http://localhost:8080/health || exit 1`",
                df.path, deduct=2,
            )

    def _check_environments(self, files: List[RepoFile]):
        env_separation = bool(re.search(
            r'(?i)(staging|production|prod|development|dev)\s*[:=]|APP_ENV|NODE_ENV|ENVIRONMENT|RAILS_ENV',
            " ".join(f.content for f in files)
        ))
        if not env_separation:
            self.add_finding(
                Severity.MEDIUM,
                "No Environment Separation Detected",
                "No clear distinction between development/staging/production environments found.",
                "Use environment variables (NODE_ENV, APP_ENV) to configure environment-specific behavior.",
                deduct=6,
            )

    def _check_ci_secrets(self, ci_files: List[RepoFile]):
        for f in ci_files:
            for i, line in enumerate(f.lines, 1):
                if re.search(r'(?i)(password|secret|api_key|token)\s*:\s*[A-Za-z0-9]{8,}', line):
                    if not re.search(r'(?i)\$\{\{|secrets\.|env\.|getenv', line):
                        self.add_finding(
                            Severity.CRITICAL,
                            "Secret Hardcoded in CI Configuration",
                            f"Potential hardcoded credential in CI config `{f.path}` at line {i}.",
                            "Use CI/CD secrets management (GitHub Secrets, GitLab Variables, etc.). Never hardcode credentials.",
                            f.path, i, deduct=25,
                        )
