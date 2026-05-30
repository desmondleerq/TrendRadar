#!/usr/bin/env python3
"""VibeCheck — AI Production Readiness Assessor"""
import os
import sys

if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8080"))
    reload = os.getenv("ENV", "production").lower() == "development"

    print(f"""
╔══════════════════════════════════════════════════════╗
║         VibeCheck — Production Readiness AI          ║
║  Powered by Claude  |  10 Dimensions  |  Real-time   ║
╚══════════════════════════════════════════════════════╝

  🌐  Open: http://localhost:{port}
  🔐  Set ANTHROPIC_API_KEY to enable AI analysis
  📦  GitHub token optional (higher rate limits)

  Required env vars:
    ANTHROPIC_API_KEY=sk-ant-...
""")

    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )
