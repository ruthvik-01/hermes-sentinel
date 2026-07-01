# System Design

## Overview

Hermes Sentinel is built with Clean Architecture principles, ensuring business logic is separated from infrastructure concerns.

## Architecture Layers

```
Presentation Layer (FastAPI API)
    ↓
Application Layer (Use Cases)
    ↓
Domain Layer (Entities, Services)
    ↓
Infrastructure Layer (DB, Tools, AI)
```

### Key Principles

1. **Dependency Rule**: Dependencies flow inward
2. **Separation of Concerns**: Each layer has one responsibility
3. **Testability**: Domain layer is pure and testable without infrastructure

## Components

### Backend

- **FastAPI**: Web framework with async support
- **SQLAlchemy**: Async ORM for PostgreSQL
- **Celery**: Task queue for scan execution
- **Redis**: Cache and message broker
- **Pydantic**: Validation and settings

### Frontend

- **React 18**: UI framework
- **TypeScript**: Type safety
- **Tailwind CSS**: Styling
- **Vite**: Build tool
- **Zustand**: State management

## Data Flow

1. Frontend requests assessment → POST /api/v1/assessments
2. FastAPI validates request → CreateAssessmentUseCase
3. Use case creates domain entity → Assessment
4. Repository persists to PostgreSQL
5. Celery task triggered for scan
6. Teams execute security tools
7. Results streamed via WebSocket to frontend
