# Hermes Sentinel

## AI-Powered Security Assessment & Cloud Architecture Intelligence Platform

Hermes Sentinel is a production-grade AI security platform that performs authorized security assessments on web applications and cloud infrastructure. It behaves like an experienced Security Architect, not a traditional vulnerability scanner.

### Core Philosophy

**Hermes is NOT responsible for performing scans. Hermes is responsible for:**
- Thinking
- Planning
- Orchestrating
- Analyzing
- Explaining
- Prioritizing
- Reporting

Security tools perform the technical work. The backend executes the tools. Hermes decides what should happen next.

### Architecture

- **Clean Architecture** - Domain-driven with clear separation of concerns
- **Event-Driven** - Async processing with Redis/Celery
- **Professional Grade** - Production-ready with comprehensive testing

### Quick Start

```bash
# Clone and enter project
cd hermes-sentinel

# Start all services
docker-compose up -d

# Backend
cd backend
poetry install
poetry run uvicorn hermes_sentinel.main:app --reload

# Frontend
cd frontend
npm install
npm run dev
```

### Documentation

- [Architecture](docs/architecture/system-design.md)
- [API Design](docs/architecture/api-design.md)
- [Deployment](docs/deployment/production.md)

### License

MIT
