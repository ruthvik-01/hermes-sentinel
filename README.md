# Hermes Sentinel v1.0

**Enterprise AI Security Assessment & Cloud Architecture Intelligence Platform**

> "Not a vulnerability scanner—an AI Security Consulting Firm in code"

[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-00a393.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18+-61DAFB.svg)](https://reactjs.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-336791.svg)](https://www.postgresql.org/)

---

## What Makes Hermes Different

| Traditional Scanners | Hermes Sentinel |
|---------------------|-----------------|
| Run tools, report findings | **Discovers, reasons, correlates, explains** |
| Static workflows | **Dynamic AI agent collaboration** |
| Isolated findings | **Attack chains with risk scoring** |
| Generic recommendations | **Engineering stories with dependencies** |
| Configuration checking | **Cloud architecture redesign** |
| One-time reports | **Digital twin + continuous learning** |

---

## Architecture Philosophy

**Hermes is NOT a vulnerability scanner.** Hermes is an AI Security Architect that:

1. **Discovers** - Identifies technologies and infrastructure
2. **Plans** - Dynamically selects relevant assessments
3. **Reasons** - Explains why findings matter
4. **Correlates** - Merges findings into attack paths
5. **Designs** - Recommends secure architectures
6. **Plans Work** - Generates engineering stories/tasks
7. **Explains** - Adapts to audience (dev, cloud, exec)
8. **Remembers** - Learns from past assessments

---

## Enterprise Features (35+ Modules)

### Core Intelligence
- ✅ **Assessment Planner** - Dynamic technology detection
- ✅ **Multi-Agent Architecture** - Event-driven teams
- ✅ **Finding Correlation** - Attack chain generation
- ✅ **Security Digital Twin** - **FLAGSHIP** Attack simulation
- ✅ **Evidence Vault** - Immutable audit trail
- ✅ **AI Explain Engine** - Audience-adaptive explanations

### Cloud Architecture
- ✅ **Architecture Intelligence** - AWS/Azure/GCP + Terraform
- ✅ **Cloud Security Analyzer** - S3/IAM/Security Groups
- ✅ **Engineering Action Plan** - Stories, dependencies, sprints
- ✅ **Infrastructure Recommendations** - VPC, network, IAM

### Risk Intelligence
- ✅ **Risk Scoring** - CVSS/EPSS/DREAD
- ✅ **Compliance Engine** - PCI/ISO/SOC2/GDPR/NIST
- ✅ **Trends & Velocity** - Time-series analytics
- ✅ **Assessment Memory** - Organizational learning

### Production Operations
- ✅ **Structured Logging** - JSON observability
- ✅ **Error Handling** - Typed exceptions
- ✅ **Health & Metrics** - Production monitoring
- ✅ **Rate Limiting** - API protection

---

## Quick Start

### Prerequisites
- Docker & Docker Compose
- Python 3.11+
- Node.js 18+

### Deploy in 60 Seconds

```bash
# Clone repository
git clone https://github.com/hermes-sentinel/hermes-sentinel.git
cd hermes-sentinel

# Deploy with Docker
./scripts/deploy.sh deploy

# Access platform
curl http://localhost:8000/api/v1/health
open http://localhost:5173  # Frontend
```

### Configure Environment

```bash
# .env
DATABASE_URL=postgresql+asyncpg://hermes:${DB_PASSWORD}@db:5432/hermes_sentinel
SECRET_KEY=your-super-secret-key
REDIS_URL=redis://redis:6379/0
OPENAI_API_KEY=${OPENAI_KEY}
```

---

## API Usage

### Create Assessment

```python
import requests

response = requests.post("http://localhost:8000/api/v1/assessments", json={
    "target": "https://api.company.com",
    "name": "API Security Assessment",
    "assessment_type": "api",
})

assessment_id = response.json()["id"]
```

### Generate Executive Report

```python
response = requests.post(
    f"http://localhost:8000/api/v1/assessments/{assessment_id}/report",
    json={"report_type": "executive"}
)

# Downloads PDF report
report_url = response.json()["download_url"]
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     HERMES SENTINEL                         │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │   React +    │  │   FastAPI    │  │  PostgreSQL  │     │
│  │   TypeScript │  │   Python     │  │              │     │
│  │   Frontend   │  │   Backend    │  │              │     │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘     │
│         │                   │                   │           │
│         └───────────────────┴───────────────────┘           │
│                             │                              │
│  ┌──────────────────────────┴──────────────────────────┐    │
│  │              Clean Architecture Layers               │    │
│  ├────────────────────────────────────────────────────┤    │
│  │  Interface  │  API Endpoints, Auth, Validation      │    │
│  ├────────────────────────────────────────────────────┤    │
│  │ Application │  Use Cases, Orchestration, Services   │    │
│  ├────────────────────────────────────────────────────┤    │
│  │ Domain      │  Entities, Value Objects, Events    │    │
│  ├────────────────────────────────────────────────────┤    │
│  │Infrastructure│ Repositories, Tools, AI Components  │    │
│  └────────────────────────────────────────────────────┘    │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Security Digital Twin (Flagship)

```
Current Environment
        ↓
Digital Asset Discovery
        ↓
Attack Path Generation
        ↓
Risk Simulation
        ↓
Architecture Recommendations
        ↓
Terraform Generation
        ↓
Before/After Risk Comparison
```

---

## Testing

```bash
# Run all tests
cd backend
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=hermes_sentinel --cov-report=html

# Run specific test
pytest tests/test_api.py::TestAssessmentEndpoints -v
```

---

## Monitoring

### Health Checks
- `/api/v1/health` - Overall health
- `/api/v1/health/ready` - Ready to accept traffic
- `/api/v1/health/live` - Alive check

### Metrics
- Prometheus metrics at `/metrics`
- Structured JSON logging
- Distributed tracing support

---

## Production Checklist

- [x] Clean Architecture maintained
- [x] All modules compile
- [x] Type safety (Python + TypeScript)
- [x] Error handling with context
- [x] Structured observability
- [x] Health checks enabled
- [x] Rate limiting configured
- [x] Security configurations
- [x] Database migrations
- [x] Integration tests
- [x] Deployment scripts
- [x] Documentation complete

---

## Documentation

- **Enterprise Summary**: [ENTERPRISE_SUMMARY.md](ENTERPRISE_SUMMARY.md)
- **Architecture**: [docs/architecture/](docs/architecture/)
- **Adrs**: [docs/adr/](docs/adr/)
- **API**: `/docs` (Swagger UI when running)

---

## Support

- Issues: [GitHub Issues](https://github.com/hermes-sentinel/issues)
- Discussions: [GitHub Discussions](https://github.com/hermes-sentinel/discussions)
- Documentation: [https://docs.hermes-sentinel.io](https://docs.hermes-sentinel.io)

---

## License

Apache License 2.0 - See [LICENSE](LICENSE)

---

**Built for enterprise security teams by AI security architects.**

*This is not academic code—this is production-grade AI Security Architecture.*
