# ADR-004: FastAPI for API Framework

## Status
Accepted

## Context

Backend requirements:
- Async/await for concurrent operations
- Automatic OpenAPI documentation
- WebSocket support for live updates
- Type safety and validation
- Easy dependency injection

## Decision

Use **FastAPI** as the primary API framework.

### Rationale

1. **Native Async Support**
   - Full async/await support
   - Efficient handling of concurrent scans
   - WebSocket support for real-time updates

2. **Type Safety**
   - Pydantic models for request/response
   - Automatic validation
   - Editor autocomplete

3. **Performance**
   - ASGI-based (Uvicorn)
   - Starlette foundation
   - One of the fastest Python frameworks

4. **Ecosystem**
   - JWT: fastapi-users
   - Auth: fastapi-jwt
   - Rate limiting: fastapi-limiter

### Project Structure

```
src/hermes_sentinel/
├── api/              # FastAPI routes
c├── application/      # Use cases
├── domain/           # Business logic
└── infrastructure/   # External services
```

## Consequences

### Positive
- Fast development
- Automatic docs at /docs
- Type-safe
- Great ecosystem

### Negative
- Still maturing (less battle-tested than Django/Flask)
- Learning curve for decorators

## Alternatives Considered

- **Django**: Too opinionated, ORM couples domain
- **Flask**: No native async, requires more boilerplate
- **Starlette**: Direct but less batteries-included
