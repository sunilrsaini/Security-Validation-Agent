from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from src.config import settings
from src.database import engine, Base

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure tables exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "### Enterprise Autonomous DevSecOps & AI Security Validation Platform\n\n"
        "Sentinel is an enterprise-grade Autonomous DevSecOps Governance and Security Validation suite. "
        "It integrates multi-engine scanning with an interconnected **Multi-Agent Mesh** governed by an "
        "autonomous orchestrator to deliver comprehensive continuous security attestation.\n\n"
        "### Core Capabilities:\n"
        "* **Multi-Engine Security Scanning**: Unified orchestration across SAST (Semgrep, Sonar), DAST (OWASP ZAP), "
        "SCA (Trivy, OSV), Secret Detection (Trufflehog, Gitleaks), and IaC (Checkov).\n"
        "* **AI Agent Orchestration**: Multi-agent evaluation analyzing codebases for prompt injection, "
        "model route integrity, and novel zero-day business logic vulnerabilities.\n"
        "* **Dual-Lens Evaluation**: Simultaneously audits mapped regulatory checklists (OWASP ASVS, PCI-DSS, SOC2, EvalRisk) "
        "and hunts for unlisted vulnerabilities.\n"
        "* **Real-Time Telemetry**: Live stdout/stderr log streaming and 5-phase DAG pipeline execution.\n"
        "* **Production Decision Gates**: Cryptographically signed audit ledgers and release approval gates.\n"
        "* **Enterprise IAM & RBAC**: JWT Bearer authentication with granular role enforcement for System Admin, "
        "Security Admin, Security User, and Auditor roles."
    ),
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=None,   # Custom Sentinel Swagger UI mounted at /docs below
    redoc_url=None,  # Custom Sentinel ReDoc mounted at /redoc below
    lifespan=lifespan
)

app.mount("/assets", StaticFiles(directory="src/assets"), name="assets")

from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse

@app.get("/docs", include_in_schema=False)
async def custom_scalar_docs() -> HTMLResponse:
    scalar_html = f"""<!doctype html>
<html>
  <head>
    <title>{settings.PROJECT_NAME} - Developer API Reference</title>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <link rel="icon" type="image/svg+xml" href="/assets/sentinel-logo.svg" />
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
      :root {{
        --sentinel-brand: #38bdf8;
        --sentinel-hover: #0ea5e9;
      }}
      body {{
        margin: 0;
        padding: 0;
        font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
      }}
      /* Premium Top Header */
      .sentinel-portal-bar {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        background: #000000;
        border-bottom: 2px solid var(--sentinel-brand);
        padding: 12px 28px;
        position: sticky;
        top: 0;
        z-index: 1000;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
      }}
      .sentinel-portal-brand {{
        display: flex;
        align-items: center;
        gap: 14px;
      }}
      .sentinel-portal-logo {{
        height: 34px;
        width: 34px;
        filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.5));
      }}
      .sentinel-portal-title {{
        color: #ffffff;
        font-size: 1.1rem;
        font-weight: 800;
        letter-spacing: -0.3px;
        display: flex;
        align-items: center;
        gap: 10px;
      }}
      .sentinel-portal-badge {{
        background: rgba(56, 189, 248, 0.2);
        border: 1px solid var(--sentinel-brand);
        color: var(--sentinel-brand);
        font-size: 0.72rem;
        font-weight: 700;
        padding: 2px 8px;
        border-radius: 9999px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }}
      .sentinel-nav-links {{
        display: flex;
        align-items: center;
        gap: 12px;
      }}
      .sentinel-nav-btn {{
        color: #d1d5db;
        text-decoration: none;
        font-size: 0.84rem;
        font-weight: 600;
        padding: 7px 14px;
        border-radius: 8px;
        border: 1px solid rgba(255, 255, 255, 0.15);
        background: rgba(255, 255, 255, 0.05);
        transition: all 0.2s ease;
      }}
      .sentinel-nav-btn:hover {{
        background: var(--sentinel-brand);
        color: #000000;
        border-color: var(--sentinel-brand);
      }}
      .sentinel-nav-btn.active {{
        background: var(--sentinel-brand);
        color: #000000;
        border-color: var(--sentinel-brand);
        font-weight: 700;
      }}
      /* High-contrast, clean theme tokens for Scalar modern developer UI */
      .light-mode {{
        --scalar-color-1: #0f172a;
        --scalar-color-2: #334155;
        --scalar-color-3: #64748b;
        --scalar-color-accent: #38bdf8;
        --scalar-background-1: #ffffff;
        --scalar-background-2: #f8fafc;
        --scalar-background-3: #e2e8f0;
        --scalar-border-color: #e2e8f0;
        --scalar-sidebar-background-1: #f8fafc;
      }}
      .dark-mode {{
        --scalar-color-1: #f8fafc;
        --scalar-color-2: #cbd5e1;
        --scalar-color-3: #94a3b8;
        --scalar-color-accent: #38bdf8;
        --scalar-background-1: #0b0f17;
        --scalar-background-2: #111827;
        --scalar-background-3: #1f2937;
        --scalar-border-color: #1f2937;
        --scalar-sidebar-background-1: #070a10;
      }}
    </style>
  </head>
  <body>
    <header class="sentinel-portal-bar">
      <div class="sentinel-portal-brand">
        <img class="sentinel-portal-logo" src="/assets/sentinel-logo.svg" alt="Sentinel Logo" />
        <span class="sentinel-portal-title">
          Sentinel Security Platform
          <span class="sentinel-portal-badge">v1.0 API Portal</span>
        </span>
      </div>
      <div class="sentinel-nav-links">
        <a href="/docs" class="sentinel-nav-btn active">⚡ Modern Side-by-Side</a>
        <a href="/swagger" class="sentinel-nav-btn">Swagger UI</a>
        <a href="/redoc" class="sentinel-nav-btn">ReDoc</a>
      </div>
    </header>

    <script
      id="api-reference"
      data-url="{app.openapi_url or f'{settings.API_V1_STR}/openapi.json'}"
      data-configuration='{{"theme":"default","darkMode":false,"layout":"modern","hideModels":true,"showSidebar":true,"searchHotKey":"k"}}'
    ></script>
    <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
  </body>
</html>"""
    return HTMLResponse(content=scalar_html)

@app.get("/swagger", include_in_schema=False)
async def swagger_clean_ui() -> HTMLResponse:
    swagger = get_swagger_ui_html(
        openapi_url=app.openapi_url or f"{settings.API_V1_STR}/openapi.json",
        title=f"{settings.PROJECT_NAME} - Swagger UI",
        swagger_favicon_url="/assets/sentinel-logo.svg",
    )
    custom_swagger_style = """
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
      :root {
        --sentinel-brand: #38bdf8;
        --sentinel-hover: #0ea5e9;
        --bg-page: #f8fafc;
        --card-bg: #ffffff;
        --border-color: #e2e8f0;
        --text-primary: #0f172a;
        --text-secondary: #475569;
        --text-muted: #64748b;
      }
      body {
        background-color: var(--bg-page) !important;
        font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif !important;
        color: var(--text-primary) !important;
        margin: 0;
      }
      code, pre, .microlight, .opblock-summary-path {
        font-family: 'JetBrains Mono', monospace !important;
      }
      /* Top Navbar */
      .sentinel-portal-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        background: #000000;
        border-bottom: 3px solid var(--sentinel-brand);
        padding: 12px 32px;
        position: sticky;
        top: 0;
        z-index: 1000;
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.15);
      }
      .sentinel-portal-brand {
        display: flex;
        align-items: center;
        gap: 14px;
      }
      .sentinel-portal-logo {
        height: 36px;
        width: 36px;
        filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.6));
      }
      .sentinel-portal-title {
        color: #ffffff;
        font-size: 1.15rem;
        font-weight: 800;
        letter-spacing: -0.3px;
        display: flex;
        align-items: center;
        gap: 10px;
      }
      .sentinel-portal-badge {
        background: rgba(56, 189, 248, 0.2);
        border: 1px solid var(--sentinel-brand);
        color: var(--sentinel-brand);
        font-size: 0.72rem;
        font-weight: 700;
        padding: 2px 8px;
        border-radius: 9999px;
        text-transform: uppercase;
      }
      .sentinel-nav-links {
        display: flex;
        align-items: center;
        gap: 10px;
      }
      .sentinel-nav-btn {
        color: #d1d5db;
        text-decoration: none;
        font-size: 0.84rem;
        font-weight: 600;
        padding: 7px 14px;
        border-radius: 8px;
        border: 1px solid rgba(255, 255, 255, 0.15);
        background: rgba(255, 255, 255, 0.05);
        transition: all 0.2s ease;
      }
      .sentinel-nav-btn:hover {
        background: var(--sentinel-brand);
        color: #000000;
        border-color: var(--sentinel-brand);
      }
      .sentinel-nav-btn.active {
        background: var(--sentinel-brand);
        color: #000000;
        border-color: var(--sentinel-brand);
        font-weight: 700;
      }
      /* Swagger Container */
      .swagger-ui {
        max-width: 1400px;
        margin: 0 auto;
        padding: 24px 32px 80px 32px;
      }
      .swagger-ui .topbar {
        display: none !important;
      }
      /* Info Card */
      .swagger-ui .info {
        background: #ffffff !important;
        border: 1px solid var(--border-color) !important;
        border-top: 4px solid var(--sentinel-brand) !important;
        border-radius: 16px !important;
        padding: 32px 40px !important;
        margin: 16px 0 28px 0 !important;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.04) !important;
      }
      .swagger-ui .info .title {
        color: #0f172a !important;
        font-size: 2.2rem !important;
        font-weight: 800 !important;
        letter-spacing: -0.5px !important;
      }
      .swagger-ui .info .title small.version-stamp {
        background: rgba(56, 189, 248, 0.12) !important;
        border: 1px solid var(--sentinel-brand) !important;
        color: var(--sentinel-brand) !important;
        border-radius: 9999px !important;
        padding: 4px 12px !important;
        font-size: 0.8rem !important;
        font-weight: 700 !important;
      }
      .swagger-ui .info h3 {
        color: var(--sentinel-brand) !important;
        font-size: 1.05rem !important;
        font-weight: 700 !important;
        margin-top: 24px !important;
      }
      .swagger-ui .info p, .swagger-ui .info li {
        color: var(--text-secondary) !important;
        font-size: 0.95rem !important;
        line-height: 1.7 !important;
      }
      /* Server bar */
      .swagger-ui .scheme-container {
        background: #ffffff !important;
        border: 1px solid var(--border-color) !important;
        border-radius: 12px !important;
        padding: 16px 24px !important;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.02) !important;
        margin-bottom: 24px !important;
      }
      /* Operation Tags */
      .swagger-ui .opblock-tag {
        color: #0f172a !important;
        font-weight: 800 !important;
        font-size: 1.25rem !important;
        border-bottom: 2px solid #e2e8f0 !important;
        padding: 24px 0 12px 0 !important;
      }
      /* Endpoint blocks */
      .swagger-ui .opblock {
        background: #ffffff !important;
        border: 1px solid var(--border-color) !important;
        border-radius: 10px !important;
        margin-bottom: 12px !important;
        box-shadow: 0 1px 4px rgba(0, 0, 0, 0.03) !important;
        transition: all 0.2s ease !important;
      }
      .swagger-ui .opblock:hover {
        border-color: #cbd5e1 !important;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.06) !important;
      }
      .swagger-ui .opblock .opblock-summary {
        padding: 12px 18px !important;
      }
      .swagger-ui .opblock .opblock-summary-method {
        border-radius: 6px !important;
        font-weight: 700 !important;
        font-size: 0.8rem !important;
        min-width: 80px !important;
        text-align: center !important;
      }
      .swagger-ui .opblock.opblock-post { border-left: 4px solid var(--sentinel-brand) !important; }
      .swagger-ui .opblock.opblock-post .opblock-summary-method {
        background: var(--sentinel-brand) !important;
        color: #000000 !important;
      }
      .swagger-ui .opblock.opblock-get { border-left: 4px solid #0284c7 !important; }
      .swagger-ui .opblock.opblock-get .opblock-summary-method {
        background: #0284c7 !important;
        color: #ffffff !important;
      }
      .swagger-ui .opblock.opblock-put { border-left: 4px solid #d97706 !important; }
      .swagger-ui .opblock.opblock-put .opblock-summary-method {
        background: #d97706 !important;
        color: #ffffff !important;
      }
      .swagger-ui .opblock.opblock-delete { border-left: 4px solid #dc2626 !important; }
      .swagger-ui .opblock.opblock-delete .opblock-summary-method {
        background: #dc2626 !important;
        color: #ffffff !important;
      }
      .swagger-ui .opblock-summary-path {
        color: #0f172a !important;
        font-size: 0.95rem !important;
        font-weight: 600 !important;
      }
      .swagger-ui .opblock-summary-description {
        color: var(--text-muted) !important;
        font-size: 0.86rem !important;
      }
      .swagger-ui .opblock-body {
        background: #fbfcfd !important;
        border-top: 1px solid var(--border-color) !important;
        padding: 24px !important;
      }
      /* Buttons */
      .swagger-ui .btn.authorize {
        background: rgba(56, 189, 248, 0.1) !important;
        border: 1px solid var(--sentinel-brand) !important;
        color: var(--sentinel-brand) !important;
        border-radius: 8px !important;
        font-weight: 700 !important;
      }
      .swagger-ui .btn.authorize:hover {
        background: var(--sentinel-brand) !important;
        color: #000000 !important;
      }
      .swagger-ui .btn.execute {
        background: var(--sentinel-brand) !important;
        border: none !important;
        color: #000000 !important;
        font-weight: 700 !important;
        border-radius: 8px !important;
        padding: 8px 24px !important;
        box-shadow: 0 2px 8px rgba(56, 189, 248, 0.3) !important;
      }
      /* Hide schemas/models at bottom */
      .swagger-ui section.models {
        display: none !important;
      }
    </style>
    """
    banner = """
    <header class="sentinel-portal-bar">
      <div class="sentinel-portal-brand">
        <img class="sentinel-portal-logo" src="/assets/sentinel-logo.svg" alt="Sentinel Logo" />
        <span class="sentinel-portal-title">
          Sentinel Security Platform
          <span class="sentinel-portal-badge">Swagger UI</span>
        </span>
      </div>
      <div class="sentinel-nav-links">
        <a href="/docs" class="sentinel-nav-btn">⚡ Modern Side-by-Side</a>
        <a href="/swagger" class="sentinel-nav-btn active">Swagger UI</a>
        <a href="/redoc" class="sentinel-nav-btn">ReDoc</a>
      </div>
    </header>
    """
    content = swagger.body.decode("utf-8")
    content = content.replace("</head>", f"{custom_swagger_style}</head>")
    content = content.replace("<body>", f"<body>\n{banner}")
    return HTMLResponse(content=content)

from fastapi.openapi.docs import get_redoc_html

@app.get("/redoc", include_in_schema=False)
async def custom_redoc_html() -> HTMLResponse:
    redoc = get_redoc_html(
        openapi_url=app.openapi_url or f"{settings.API_V1_STR}/openapi.json",
        title=f"{settings.PROJECT_NAME} - ReDoc",
        redoc_favicon_url="/assets/sentinel-logo.svg",
    )
    redoc_css = """
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --sentinel-500: #38bdf8;
            --sentinel-600: #0ea5e9;
        }
        body {
            font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif !important;
            margin: 0;
            background-color: #ffffff !important;
        }
        code, pre {
            font-family: 'JetBrains Mono', monospace !important;
        }
        /* Top Navigation Bar */
        .redoc-topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            background: #000000;
            border-bottom: 3px solid var(--sentinel-500);
            padding: 12px 32px;
            position: sticky;
            top: 0;
            z-index: 1000;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.15);
        }
        .redoc-topbar-left {
            display: flex;
            align-items: center;
            gap: 14px;
        }
        .redoc-topbar-logo {
            height: 36px;
            width: 36px;
            filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.5));
        }
        .redoc-topbar-title {
            color: #ffffff;
            font-size: 1.15rem;
            font-weight: 800;
            letter-spacing: -0.3px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .redoc-topbar-badge {
            background: rgba(56, 189, 248, 0.2);
            border: 1px solid var(--sentinel-500);
            color: var(--sentinel-500);
            font-size: 0.72rem;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 9999px;
            text-transform: uppercase;
        }
        .redoc-nav-links {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .redoc-nav-btn {
            color: #d1d5db;
            text-decoration: none;
            font-size: 0.84rem;
            font-weight: 600;
            padding: 7px 14px;
            border-radius: 8px;
            border: 1px solid rgba(255, 255, 255, 0.15);
            background: rgba(255, 255, 255, 0.05);
            transition: all 0.2s ease;
        }
        .redoc-nav-btn:hover {
            background: var(--sentinel-500);
            color: #000000;
            border-color: var(--sentinel-500);
        }
        .redoc-nav-btn.active {
            background: var(--sentinel-500);
            color: #000000;
            border-color: var(--sentinel-500);
            font-weight: 700;
        }
        /* ReDoc Sidebar & Content Polish */
        .menu-content {
            background-color: #f8fafc !important;
            border-right: 1px solid #e2e8f0 !important;
        }
        .menu-item.active {
            background: rgba(56, 189, 248, 0.12) !important;
            color: var(--sentinel-500) !important;
            border-left: 3px solid var(--sentinel-500) !important;
            font-weight: 700 !important;
        }
    </style>
    """
    redoc_topbar = """
    <div class="redoc-topbar">
        <div class="redoc-topbar-left">
            <img class="redoc-topbar-logo" src="/assets/sentinel-logo.svg" alt="Sentinel" />
            <span class="redoc-topbar-title">
              Sentinel Security Platform
              <span class="redoc-topbar-badge">ReDoc</span>
            </span>
        </div>
        <div class="redoc-nav-links">
            <a href="/docs" class="redoc-nav-btn">⚡ Modern Side-by-Side</a>
            <a href="/swagger" class="redoc-nav-btn">Swagger UI</a>
            <a href="/redoc" class="redoc-nav-btn active">ReDoc</a>
        </div>
    </div>
    """
    html_content = redoc.body.decode("utf-8")
    html_content = html_content.replace("</head>", f"{redoc_css}</head>")
    html_content = html_content.replace("<body>", f"<body>\n{redoc_topbar}")
    return HTMLResponse(content=html_content)

# CORS configuration - dynamically matches and reflects Origin header to allow credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:4173",
        "http://127.0.0.1:4173",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "https://sentinal.sva.caas-cnp-apps-np.com.intrasentinel"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "*"],
)

@app.get("/health")
async def health_check():
    return {"status": "ok", "service": settings.PROJECT_NAME}

# Mount Routers
from src.api.v1 import projects, compliance, vulnerabilities, auth, users, git, orchestration, audit, notifications
from src.ai_engine.router import router as ai_engine_router

app.include_router(auth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["auth"])
app.include_router(users.router, prefix=f"{settings.API_V1_STR}/users", tags=["users"])
app.include_router(projects.router, prefix=f"{settings.API_V1_STR}/projects", tags=["projects"])
app.include_router(git.router, prefix=f"{settings.API_V1_STR}/git", tags=["git"])
app.include_router(compliance.router, prefix=f"{settings.API_V1_STR}/compliance", tags=["compliance"])
app.include_router(vulnerabilities.router, prefix=f"{settings.API_V1_STR}/vulnerabilities", tags=["vulnerabilities"])
app.include_router(audit.router, prefix=f"{settings.API_V1_STR}/audit", tags=["audit"])
app.include_router(notifications.router, prefix=f"{settings.API_V1_STR}", tags=["notifications"])
app.include_router(orchestration.router, prefix=f"{settings.API_V1_STR}/orchestration", tags=["orchestration"])
app.include_router(orchestration.router, prefix=f"{settings.API_V1_STR}", tags=["orchestration-direct"])
app.include_router(orchestration.router, prefix="", tags=["orchestration-root"])
app.include_router(ai_engine_router, prefix="/api/ai", tags=["ai-engine"])

