import re
from typing import List
from .base import BaseAnalyzer, RepoFile
from ..models.schemas import DimensionResult, Severity


class ObservabilityAnalyzer(BaseAnalyzer):
    key = "observability"
    name = "Observability"
    weight = 0.10
    icon = "📡"

    def analyze(self, files: List[RepoFile]) -> DimensionResult:
        all_content = " ".join(f.content for f in files)
        all_code = [f for f in files if f.ext in {"py", "js", "ts", "jsx", "tsx"}]

        self._check_logging(files, all_code, all_content)
        self._check_health_endpoints(files, all_content)
        self._check_error_tracking(all_content)
        self._check_metrics(all_content)
        self._check_request_tracing(all_content)
        self._check_structured_logging(files, all_content)

        score = self._score
        if score >= 80:
            summary = "Good observability setup. Logging, monitoring, and health checks are in place."
        elif score >= 60:
            summary = "Partial observability. Missing critical monitoring components for production."
        else:
            summary = "Severely lacking observability. You won't know when this app breaks in production."

        return self.build_result(summary)

    def _check_logging(self, files, code_files, all_content):
        logging_frameworks = [
            "import logging", "from logging", "winston", "pino", "bunyan",
            "morgan", "log4j", "slf4j", "logrus", "zap", "zerolog"
        ]
        has_logging = any(fw in all_content for fw in logging_frameworks)

        print_patterns = self.search_pattern(code_files, r'(?<!\w)print\s*\(|console\.(log|debug|info|warn|error)\s*\(')
        has_prints = len(print_patterns) > 3

        if not has_logging:
            self.add_finding(
                Severity.HIGH,
                "No Logging Framework Detected",
                "No structured logging library found. Without proper logging, debugging production issues is nearly impossible.",
                "Integrate a logging framework: Python's `logging` module, Winston (Node.js), or similar.",
                deduct=20,
            )
        elif has_prints and not has_logging:
            self.add_finding(
                Severity.MEDIUM,
                "Using print() Instead of Logging Framework",
                f"Found {len(print_patterns)} print()/console.log() calls. These lack log levels, timestamps, and structured output.",
                "Replace print statements with a proper logging framework for production-grade log management.",
                deduct=8,
            )

        log_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "debug", "info", "warn", "error"]
        has_log_levels = any(level in all_content for level in log_levels)
        if has_logging and not has_log_levels:
            self.add_finding(
                Severity.MEDIUM,
                "Logging Without Log Levels",
                "Logging library is imported but no log level calls (INFO, WARNING, ERROR) detected.",
                "Use appropriate log levels: DEBUG for development, INFO for operations, ERROR for failures.",
                deduct=5,
            )

    def _check_health_endpoints(self, files, all_content):
        health_patterns = [
            r'/health', r'/healthz', r'/health-check', r'/ping', r'/status',
            r'health_check', r'healthcheck', r'liveness', r'readiness'
        ]
        has_health = any(re.search(p, all_content, re.IGNORECASE) for p in health_patterns)

        has_routes = bool(re.search(r'@app\.(get|route|post)|router\.(get|post)|app\.listen', all_content))

        if has_routes and not has_health:
            self.add_finding(
                Severity.HIGH,
                "No Health Check Endpoint",
                "No /health or /healthz endpoint detected. Load balancers and orchestrators (k8s) need health checks.",
                "Add a /health endpoint returning service status and dependency health. Required for container orchestration.",
                deduct=12,
            )

    def _check_error_tracking(self, all_content):
        error_tracking = [
            "sentry", "Sentry", "bugsnag", "BugSnag", "rollbar", "Rollbar",
            "datadog", "DataDog", "newrelic", "NewRelic", "honeybadger", "airbrake"
        ]
        has_tracking = any(t in all_content for t in error_tracking)

        has_api_routes = bool(re.search(r'@app\.(get|post|route)|router\.(get|post)', all_content))

        if has_api_routes and not has_tracking:
            self.add_finding(
                Severity.HIGH,
                "No Error Tracking Service",
                "No error tracking integration (Sentry, Bugsnag, etc.) detected. Production errors won't be automatically captured.",
                "Integrate Sentry or similar error tracking. Essential for production: you need to know when things break.",
                deduct=10,
            )

    def _check_metrics(self, all_content):
        metrics_tools = [
            "prometheus", "Prometheus", "statsd", "StatsD", "datadog", "metrics",
            "opentelemetry", "OpenTelemetry", "prom_client", "express-prom-bundle"
        ]
        has_metrics = any(t in all_content for t in metrics_tools)

        if not has_metrics:
            self.add_finding(
                Severity.MEDIUM,
                "No Metrics/Monitoring Instrumentation",
                "No metrics collection detected. Without metrics, you can't track performance regressions or SLAs.",
                "Add metrics: request counts, latency percentiles, error rates. Use Prometheus/OpenTelemetry.",
                deduct=5,
            )

    def _check_request_tracing(self, all_content):
        tracing = [
            "request_id", "trace_id", "correlation_id", "X-Request-ID", "X-Trace-ID",
            "opentelemetry", "jaeger", "zipkin", "trace"
        ]
        has_tracing = any(t in all_content for t in tracing)

        if not has_tracing:
            self.add_finding(
                Severity.LOW,
                "No Request ID / Distributed Tracing",
                "No request correlation IDs or distributed tracing detected. Hard to trace requests across services.",
                "Add request IDs to all requests/logs. Consider OpenTelemetry for distributed tracing.",
                deduct=3,
            )

    def _check_structured_logging(self, files, all_content):
        structured = ["structlog", "python-json-logger", "loguru", "winston", "pino", '"level":', '"timestamp":']
        has_structured = any(s in all_content for s in structured)

        has_logging = any(fw in all_content for fw in ["import logging", "winston", "pino"])

        if has_logging and not has_structured:
            self.add_finding(
                Severity.LOW,
                "No Structured Logging",
                "Logging detected but not structured (JSON format). Plain text logs are hard to query at scale.",
                "Use structlog (Python) or pino (Node.js) for JSON-structured logs compatible with log aggregators.",
                deduct=3,
            )
