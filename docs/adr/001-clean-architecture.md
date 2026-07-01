# ADR-001: Clean Architecture with Domain-Driven Design

## Status
Accepted

## Context

Hermes Sentinel is a complex AI security platform requiring:
- Clear separation between business logic and infrastructure
- Testability at all layers
- Ability to swap implementations (databases, AI providers, tools)
- Maintainability as the platform grows

## Decision

We will implement **Clean Architecture** (also known as Ports and Adapters / Hexagonal Architecture) with Domain-Driven Design patterns.

### Layer Structure

```
┌─────────────────────────────────────────────────┐
│              Presentation Layer                  │
│         (FastAPI Routes, WebSocket)             │
├─────────────────────────────────────────────────┤
│              Application Layer                   │
│         (Use Cases, Orchestrators)            │
├─────────────────────────────────────────────────┤
│                Domain Layer                      │
│  (Entities, Value Objects, Domain Services)     │
├─────────────────────────────────────────────────┤
│              Infrastructure Layer                │
│ (Database, External Tools, AI, Cache, Events) │
└─────────────────────────────────────────────────┘
```

### Layer Responsibilities

1. **Domain Layer** (Innermost)
   - Pure Python, no dependencies
   - Entities: Assessment, Finding, Team
   - Value Objects: Severity, Confidence, RiskScore
   - Repository Interfaces (abstract)
   - Domain Services: RiskAnalyzer, TeamAssigner

2. **Application Layer**
   - Use cases: CreateAssessment, RunScan, GenerateReport
   - Orchestrators: AssessmentOrchestrator
   - DTOs for crossing layer boundaries

3. **Infrastructure Layer**
   - Repository implementations (SQLAlchemy)
   - External tool wrappers
   - AI client implementations
   - Event bus implementations

4. **Presentation Layer**
   - FastAPI routes
   - Request/response schemas (Pydantic)
   - Authentication/authorization
   - WebSocket handlers

### Dependency Rule

Dependencies flow **inward only**:
- Domain knows nothing of other layers
- Application knows only Domain
- Infrastructure depends on Application + Domain
- Presentation depends on all

## Consequences

### Positive
- Business logic is pure and testable
- Easy to swap database implementations
- Clear boundaries between concerns
- Can test business logic without infrastructure

### Negative
- More upfront design required
- More boilerplate (adapters between layers)
- Steeper learning curve for new developers

## Alternatives Considered

- **MVC**: Too tightly coupled for this complexity
- **Microservices**: Overkill for initial scope, introduced network complexity
- **Serverless**: Good for scaling but harder to test orchestration logic
