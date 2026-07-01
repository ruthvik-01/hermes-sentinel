# ADR-003: Celery with Redis for Task Queue

## Status
Accepted

## Context

Security assessments are:
- Long-running (minutes to hours)
- CPU-intensive (tool execution)
- Concurrent (multiple teams, multiple scans)
- Must be durable (can't lose scan results)

## Decision

Use **Celery** with **Redis** as broker and result backend.

### Architecture

```
┌─────────────┐     ┌──────────┐     ┌─────────────────┐
│   Backend   │────▶│  Celery  │────▶│  Celery Worker  │
│   (FastAPI) │     │   Task   │     │  (Tool Runner)  │
└─────────────┘     └──────────┘     └─────────────────┘
                            │                   │
                            ▼                   ▼
                      ┌──────────┐        ┌──────────┐
                      │  Redis   │◀───────│ Results  │
                      │ (Broker) │        │ Storage  │
                      └──────────┘        └──────────┘
```

### Task Flow

1. Backend receives assessment request
2. Creates Celery task for orchestration
3. Orchestrator spawns sub-tasks per team
4. Workers execute security tools
5. Results streamed via Redis pub/sub
6. WebSocket pushes to frontend

## Consequences

### Positive
- Distributed task execution
- Automatic retry with backoff
- Task result persistence
- Easy horizontal scaling of workers

### Negative
- Operational complexity
- Redis becomes single point of failure

## Alternatives Considered

- **RQ**: Simpler but less features
- **Celery + RabbitMQ**: More robust but more complex
- **Temporal.io**: Heavy-weight for this stage
