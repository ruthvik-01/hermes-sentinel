# Hermes Sentinel — Implementation Plan

> **Professional AI Security Assessment Platform**
> **Architecture:** Clean Architecture | Domain-Driven Design | Event-Driven
> **Tech Stack:** FastAPI + PostgreSQL + Redis + React + TypeScript + Docker + Kubernetes

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              PRESENTATION LAYER                              │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐  │
│  │   React UI   │ │ Live Scan    │ │ Reports      │ │ Engineering Plan    │  │
│  │   Dashboard  │ │ Visualization│ │ Module       │ │ Generator           │  │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              API GATEWAY LAYER                               │
│                    FastAPI + JWT Auth + Rate Limiting                        │
│                    OpenAPI Documentation (Auto-generated)                    │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           APPLICATION LAYER                                  │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐│
│  │ Assessment   │ │ Report       │ │ Architecture │ │ Ask Hermes           ││
│  │ Orchestrator │ │ Generator    │ │ Reviewer     │ │ Interactor           ││
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘│
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            DOMAIN LAYER                                      │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐│
│  │ Entities     │ │ Value        │ │ Domain       │ │ Security             ││
│  │ (Assessment) │ │ Objects      │ │ Services     │ │ Policies             ││
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘│
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐│
│  │ Finding      │ │ Team         │ │ Risk         │ │ Cloud Architecture   ││
│  │ Entities     │ │ Assignment   │ │ Calculator   │ │ Models               ││
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘│
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         INFRASTRUCTURE LAYER                                 │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐│
│  │ AI Agent     │ │ Tool         │ │ Repository   │ │ Event Bus            ││
│  │ (Hermes      │ │ Executor     │ │ Implementations│ (Redis Pub/Sub)     ││
│  │  Brain)      │ │ (Async Task)│ │              │ │                      ││
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘│
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐│
│  │ Celery       │ │ PostgreSQL   │ │ S3/Object    │ │ External Tool        ││
│  │ Workers      │ │ Repository   │ │ Storage      │ │ Wrappers             ││
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────────────┘│
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          SECURITY TOOLS LAYER                                │
│  Discovery  │  Frontend   │  Backend    │  API        │  Database  │  Cloud │
│  ────────────────────────────────────────────────────────────────────────── │
│  • DNS/Dig  │  • Headers  │  • Auth     │  • JWT      │  • Exposure│ • IAM  │
│  • WHOIS    │  • CSP      │  • SQLi     │  • Rate     │  • Encrypt │ • VPC  │
│  • SSL/TLs  │  • CORS     │  • Cmd Inj  │  • IDOR     │  • Perms   │ • SGs  │
│  • Subdomain│  • Cookies  │  • File     │  • AuthZ    │  • Backups │ • LB   │
│  • Portscan │  • Sourcemap│  • SSRF     │  • Version  │  • Credentials│ WAF │
│  • Ffuf     │  • XSS      │  • Logic    │  • Swagger  │            │        │
│  • Playwright│  • Storage │            │             │            │        │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Domain Architecture (Clean Architecture)

### Core Entities

```python
# Domain Layer - Pure Business Logic
type AssessmentStatus = "CREATED" | "PLANNING" | "DISCOVERING" | "SCANNING" | 
                        "ANALYZING" | "REPORTING" | "COMPLETED" | "FAILED"

type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"

type Team = "FRONTEND" | "BACKEND" | "API" | "DATABASE" | "CLOUD" | "DEVOPS" | "SECURITY"

interface Assessment {
    id: UUID
    target: URL
    status: AssessmentStatus
    teams: AssessmentTeam[]
    findings: Finding[]
    startedAt: DateTime
    completedAt?: DateTime
    metadata: AssessmentMetadata
}

interface Finding {
    id: UUID
    assessmentId: UUID
    title: string
    description: string
    severity: SeverityLevel
    confidence: number // 0.0 - 1.0
    businessImpact: string
    evidence: Evidence[]
    affectedTeam: Team
    recommendation: Recommendation
    toolSource: string
    createdAt: DateTime
}

interface Recommendation {
    fixDescription: string
    estimatedTime: Duration
    difficulty: "EASY" | "MEDIUM" | "HARD"
    codeExample?: string
    references: string[]
}
```

---

## File Structure

```
hermes-sentinel/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml
│   │   ├── cd.yml
│   │   └── security-scan.yml
│   └── CODEOWNERS
├── backend/
│   ├── alembic/                    # Database migrations
│   ├── src/
│   │   ├── hermes_sentinel/
│   │   │   ├── __init__.py
│   │   │   ├── main.py             # FastAPI entry point
│   │   │   ├── config.py           # Pydantic settings
│   │   │   ├── api/                # Presentation layer
│   │   │   │   ├── v1/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── endpoints/
│   │   │   │   │   │   ├── assessments.py
│   │   │   │   │   │   ├── findings.py
│   │   │   │   │   │   ├── reports.py
│   │   │   │   │   │   ├── architecture.py
│   │   │   │   │   │   ├── teams.py
│   │   │   │   │   │   └── ask_hermes.py
│   │   │   │   │   └── deps.py
│   │   │   ├── application/        # Application layer (use cases)
│   │   │   │   ├── __init__.py
│   │   │   │   ├── assessment_orchestrator.py
│   │   │   │   ├── report_generator.py
│   │   │   │   ├── architecture_reviewer.py
│   │   │   │   ├── risk_calculator.py
│   │   │   │   └── team_assigner.py
│   │   │   ├── domain/             # Domain layer (pure business logic)
│   │   │   │   ├── __init__.py
│   │   │   │   ├── entities/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── assessment.py
│   │   │   │   │   ├── finding.py
│   │   │   │   │   ├── evidence.py
│   │   │   │   │   ├── team.py
│   │   │   │   │   └── recommendation.py
│   │   │   │   ├── value_objects/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── severity.py
│   │   │   │   │   ├── confidence.py
│   │   │   │   │   ├── url.py
│   │   │   │   │   └── risk_score.py
│   │   │   │   ├── repositories/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── assessment_repository.py
│   │   │   │   │   └── finding_repository.py
│   │   │   │   └── services/
│   │   │   │       ├── __init__.py
│   │   │   │       ├── ai_agent.py
│   │   │   │       └── risk_analyzer.py
│   │   │   ├── infrastructure/   # Infrastructure layer
│   │   │   │   ├── __init__.py
│   │   │   │   ├── database/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── models.py
│   │   │   │   │   ├── session.py
│   │   │   │   │   └── repositories/
│   │   │   │   ├── cache/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   └── redis_client.py
│   │   │   │   ├── messaging/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   └── event_bus.py
│   │   │   │   ├── security_tools/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── base.py
│   │   │   │   │   ├── discovery/
│   │   │   │   │   │   ├── __init__.py
│   │   │   │   │   │   ├── dns_scanner.py
│   │   │   │   │   │   ├── subdomain_finder.py
│   │   │   │   │   │   └── port_scanner.py
│   │   │   │   │   ├── frontend/
│   │   │   │   │   │   ├── __init__.py
│   │   │   │   │   │   ├── header_analyzer.py
│   │   │   │   │   │   └── csp_scanner.py
│   │   │   │   │   ├── backend/
│   │   │   │   │   │   ├── __init__.py
│   │   │   │   │   │   ├── auth_tester.py
│   │   │   │   │   │   └── injection_scanner.py
│   │   │   │   │   ├── api/
│   │   │   │   │   │   ├── __init__.py
│   │   │   │   │   │   └── api_security_scanner.py
│   │   │   │   │   └── cloud/
│   │   │   │   │       ├── __init__.py
│   │   │   │   │       └── cloud_scanner.py
│   │   │   │   ├── ai/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── hermes_brain.py
│   │   │   │   │   ├── planning_agent.py
│   │   │   │   │   ├── analysis_agent.py
│   │   │   │   │   └── recommendation_agent.py
│   │   │   │   └── workers/
│   │   │   │       ├── __init__.py
│   │   │   │       └── celery_app.py
│   │   │   └── core/
│   │   │       ├── __init__.py
│   │   │       ├── security.py
│   │   │       ├── logging.py
│   │   │       └── exceptions.py
│   │   └── tests/
│   │       ├── unit/
│   │       ├── integration/
│   │       └── e2e/
│   ├── pyproject.toml
│   ├── poetry.lock
│   ├── Dockerfile
│   └── docker-compose.yml
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── common/
│   │   │   │   ├── Button.tsx
│   │   │   │   ├── Card.tsx
│   │   │   │   ├── Modal.tsx
│   │   │   │   ├── Table.tsx
│   │   │   │   └── StatusIndicator.tsx
│   │   │   ├── dashboard/
│   │   │   │   ├── SecurityScore.tsx
│   │   │   │   ├── RiskTrend.tsx
│   │   │   │   └── RecentAssessments.tsx
│   │   │   ├── assessment/
│   │   │   │   ├── AssessmentForm.tsx
│   │   │   │   ├── LiveScanPanel.tsx
│   │   │   │   ├── TeamStatus.tsx
│   │   │   │   └── ProgressTracker.tsx
│   │   │   ├── findings/
│   │   │   │   ├── FindingCard.tsx
│   │   │   │   ├── FindingDetail.tsx
│   │   │   │   └── EvidenceViewer.tsx
│   │   │   ├── reports/
│   │   │   │   ├── ExecutiveSummary.tsx
│   │   │   │   ├── TechnicalReport.tsx
│   │   │   │   └── CloudArchitectureReport.tsx
│   │   │   └── ask-hermes/
│   │   │       ├── ChatInterface.tsx
│   │   │       └── SuggestedQuestions.tsx
│   │   ├── hooks/
│   │   │   ├── useAssessment.ts
│   │   │   ├── useLiveScan.ts
│   │   │   ├── useWebSocket.ts
│   │   │   └── useReports.ts
│   │   ├── services/
│   │   │   ├── api.ts
│   │   │   ├── assessment.service.ts
│   │   │   ├── websocket.service.ts
│   │   │   └── askHermes.service.ts
│   │   ├── types/
│   │   │   ├── assessment.ts
│   │   │   ├── finding.ts
│   │   │   └── api.ts
│   │   ├── store/
│   │   │   ├── index.ts
│   │   │   └── slices/
│   │   │       ├── assessmentSlice.ts
│   │   │       └── findingsSlice.ts
│   │   ├── utils/
│   │   │   └── formatters.ts
│   │   ├── App.tsx
│   │   ├── main.tsx
│   │   └── index.css
│   ├── public/
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   └── Dockerfile
├── infrastructure/
│   ├── terraform/
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   ├── outputs.tf
│   │   └── modules/
│   │       ├── vpc/
│   │       ├── eks/
│   │       └── rds/
│   └── kubernetes/
│       ├── namespace.yaml
│       ├── backend-deployment.yaml
│       ├── frontend-deployment.yaml
│       ├── ingress.yaml
│       └── secrets.yaml
├── docs/
│   ├── architecture/
│   │   ├── system-design.md
│   │   ├── data-model.md
│   │   └── api-design.md
│   ├── adr/
│   │   ├── 001-clean-architecture.md
│   │   ├── 002-postgresql.md
│   │   ├── 003-celery-redis.md
│   │   └── 004-fastapi.md
│   └── deployment/
│       ├── local.md
│       ├── staging.md
│       └── production.md
├── README.md
├── LICENSE
├── .gitignore
└── docker-compose.yml
```

---

## Commit Strategy

Every change will be committed with semantic commit messages:

```
type(scope): description

type: feat | fix | docs | style | refactor | test | chore
scope: backend | frontend | infra | docs | shared
```

Examples:
- `feat(backend): initialize FastAPI project structure`
- `feat(domain): add Assessment entity with validation`
- `feat(infra): add PostgreSQL repository implementations`
- `feat(frontend): create assessment dashboard components`
- `feat(tools): implement DNS discovery scanner`
- `test(backend): add unit tests for RiskCalculator`
- `docs: add API documentation`

---

## Phase 1 Checklist (Foundation)

- [ ] Initialize Git repository
- [ ] Create project structure (directories)
- [ ] Add .gitignore files
- [ ] Create initial README
- [ ] Setup backend FastAPI scaffold
- [ ] Setup frontend Vite + React scaffold
- [ ] Create docker-compose.yml for local dev
- [ ] Add ADR documents
- [ ] Commit: `chore: initialize project structure`

## Phase 2 Checklist (Backend Core)

- [ ] Pydantic configuration management
- [ ] PostgreSQL models (SQLAlchemy)
- [ ] Domain entities (pure Python)
- [ ] Repository interfaces (abstract base)
- [ ] Repository implementations (SQLAlchemy)
- [ ] FastAPI dependency injection setup
- [ ] JWT authentication middleware
- [ ] Rate limiting
- [ ] API endpoints skeleton
- [ ] Celery setup with Redis
- [ ] Commit each module separately

## Phase 3 Checklist (Frontend Core)

- [ ] React + Vite + TypeScript setup
- [ ] Tailwind CSS configuration
- [ ] Component library base
- [ ] Dashboard layout
- [ ] Assessment creation form
- [ ] Live scan visualization
- [ ] API integration layer
- [ ] WebSocket connection for live updates
- [ ] State management (Zustand/Redux)
- [ ] Commit each module separately

## Phase 4 Checklist (Assessment Engine)

- [ ] Tool abstraction layer
- [ ] Discovery team tools (DNS, WHOIS, SSL, subdomains)
- [ ] Frontend team tools (headers, CSP, CORS)
- [ ] Backend team tools (auth, injection tests)
- [ ] API team tools (JWT, rate limiting, IDOR)
- [ ] Database team tools (exposure, permissions)
- [ ] Cloud team tools (IAM, security groups)
- [ ] Tool execution queue
- [ ] Result aggregation
- [ ] Commit each tool team separately

## Phase 5 Checklist (AI Agent Loop)

- [ ] Hermes brain module
- [ ] Planning agent
- [ ] Analysis agent
- [ ] Confidence scoring
- [ ] Duplicate detection
- [ ] Finding correlation
- [ ] Team assignment algorithm
- [ ] Commit each agent separately

## Phase 6 Checklist (Reporting)

- [ ] Report generators
- [ ] Executive summary
- [ ] Technical report
- [ ] Engineering action plan
- [ ] Finding explanation engine
- [ ] PDF export
- [ ] Commit each report type separately

## Phase 7 Checklist (Cloud Architecture)

- [ ] Architecture review engine
- [ ] Cloud resource discovery
- [ ] Architecture recommendations
- [ ] Before/after comparison
- [ ] Terraform generation
- [ ] Commit each module separately

## Phase 8 Checklist (Production)

- [ ] Unit tests (80%+ coverage)
- [ ] Integration tests
- [ ] E2E tests
- [ ] GitHub Actions CI/CD
- [ ] Docker multi-stage builds
- [ ] Terraform infrastructure
- [ ] Kubernetes manifests
- [ ] Security scanning
- [ ] Documentation
- [ ] Final commit

---

## First Commit

Now proceeding to initialize the repository with professional-grade structure.

```bash
git init hermes-sentinel
cd hermes-sentinel
git commit --allow-empty -m "chore: initial commit"
```

Then create directory structure and first files.
