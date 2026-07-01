# API Design

## Authentication

All endpoints require a JWT token in the Authorization header:
```
Authorization: Bearer <token>
```

## Endpoints

### Assessments

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /api/v1/assessments | Create assessment |
| GET | /api/v1/assessments | List assessments |
| GET | /api/v1/assessments/{id} | Get assessment |
| POST | /api/v1/assessments/{id}/start | Start assessment |
| DELETE | /api/v1/assessments/{id} | Delete assessment |

### Findings

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/v1/findings | List findings |
| GET | /api/v1/findings/{id} | Get finding |
| GET | /api/v1/findings/{id}/explain | Explain finding |

### Live Scan

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/v1/assessments/{id}/live | Poll scan status |
| WS | /ws/assessments/{id} | WebSocket for live updates |

### Reports

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/v1/assessments/{id}/report | Generate report |

## Response Format

All responses follow a consistent structure:

```json
{
  "success": true,
  "data": { ... },
  "meta": { ... }
}
```

## Error Format

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "...",
    "details": { ... }
  }
}
```
