# ADR-002: PostgreSQL with Async SQLAlchemy

## Status
Accepted

## Context

Hermes Sentinel requires:
- Relational data model (assessments, findings, teams, evidence)
- ACID compliance for financial/risk data
- Complex queries for reporting
- High write throughput from concurrent scans

## Decision

Use **PostgreSQL** with **SQLAlchemy 2.0** in async mode.

### Rationale

1. **PostgreSQL**
   - ACID compliance guarantee
   - JSON support for flexible finding evidence
   - Full-text search for report queries
   - Excellent ecosystem and tooling
   - Managed options on all major clouds

2. **SQLAlchemy 2.0**
   - Type hints support
   - Async/await native
   - Migrations via Alembic
   - Clean separation between model and DB

### Schema Design Principles

- Separate domain models from database models
- Database models in infrastructure layer
- Use UUIDs for all primary keys
- Audit fields: created_at, updated_at
- Soft deletes via deleted_at

## Consequences

### Positive
- ACID guarantees for risk data
- Rich querying capabilities
- Strong data integrity

### Negative
- Operational complexity (backups, replication)
- Schema changes require migrations

## Alternatives Considered

- **MongoDB**: Flexible schema but weaker consistency guarantees
- **DynamoDB**: Good for scale, harder to query relationships
