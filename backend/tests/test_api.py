"""
Integration Tests for Hermes Sentinel API
Production-grade test suite.
"""

import pytest
import asyncio
from datetime import datetime
from decimal import Decimal
from typing import AsyncGenerator, Generator
from uuid import UUID, uuid4

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from hermes_sentinel.main import app
from hermes_sentinel.config import Settings

# Test database
TEST_DATABASE_URL = "postgresql+asyncpg://test:test@localhost:5432/test_hermes"


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for testing."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="session")
async def engine():
    """Create test database engine."""
    engine = create_async_engine(TEST_DATABASE_URL, echo=False)
    yield engine
    await engine.dispose()


@pytest.fixture
async def db_session(engine) -> AsyncGenerator[AsyncSession, None]:
    """Create database session for testing."""
    Session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with Session() as session:
        yield session
        await session.rollback()


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """Create test client."""
    with TestClient(app) as c:
        yield c


class TestAssessmentEndpoints:
    """Test suite for assessment API endpoints."""
    
    def test_create_assessment(self, client: TestClient):
        """Test creating a new assessment."""
        response = client.post(
            "/api/v1/assessments",
            json={
                "target": "https://example.com",
                "name": "Test Assessment",
                "description": "Integration test",
                "assessment_type": "web_application",
            }
        )
        assert response.status_code == 201
        data = response.json()
        assert "id" in data
        assert data["target"] == "https://example.com"
        assert data["status"] == "pending"
    
    def test_get_assessment_not_found(self, client: TestClient):
        """Test getting non-existent assessment."""
        response = client.get(f"/api/v1/assessments/{uuid4()}")
        assert response.status_code == 404
    
    def test_list_assessments(self, client: TestClient):
        """Test listing assessments."""
        response = client.get("/api/v1/assessments")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)
    
    def test_update_assessment_status(self, client: TestClient):
        """Test updating assessment status."""
        # Create assessment
        create_resp = client.post(
            "/api/v1/assessments",
            json={
                "target": "https://test.com",
                "name": "Status Test",
                "assessment_type": "api",
            }
        )
        assessment_id = create_resp.json()["id"]
        
        # Update status
        response = client.patch(
            f"/api/v1/assessments/{assessment_id}/status",
            json={"status": "in_progress"}
        )
        assert response.status_code == 200
        assert response.json()["status"] == "in_progress"


class TestFindingEndpoints:
    """Test suite for finding API endpoints."""
    
    def test_create_finding(self, client: TestClient):
        """Test creating a finding."""
        response = client.post(
            "/api/v1/findings",
            json={
                "title": "Test Finding",
                "description": "Test description",
                "severity": "high",
                "category": "authentication",
                "confidence": 0.85,
            }
        )
        assert response.status_code == 201
        data = response.json()
        assert data["title"] == "Test Finding"
        assert data["severity"] == "high"
    
    def test_update_finding_severity(self, client: TestClient):
        """Test updating finding severity."""
        # Create finding
        create_resp = client.post(
            "/api/v1/findings",
            json={
                "title": "Severity Test",
                "description": "Test",
                "severity": "medium",
                "category": "test",
            }
        )
        finding_id = create_resp.json()["id"]
        
        # Update severity
        response = client.patch(
            f"/api/v1/findings/{finding_id}/severity",
            json={"severity": "critical"}
        )
        assert response.status_code == 200
        assert response.json()["severity"] == "critical"


class TestHealthEndpoints:
    """Test suite for health check endpoints."""
    
    def test_health_check(self, client: TestClient):
        """Test health check endpoint."""
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
    
    def test_readiness_check(self, client: TestClient):
        """Test readiness endpoint."""
        response = client.get("/api/v1/health/ready")
        assert response.status_code == 200
        assert response.json()["ready"] is True
    
    def test_liveness_check(self, client: TestClient):
        """Test liveness endpoint."""
        response = client.get("/api/v1/health/live")
        assert response.status_code == 200


class TestCloudSecurityEndpoints:
    """Test suite for cloud security endpoints."""
    
    def test_analyze_aws_security(self, client: TestClient):
        """Test AWS security analysis endpoint."""
        response = client.post(
            "/api/v1/cloud-security/analyze",
            json={
                "provider": "aws",
                "services": ["s3", "iam", "ec2"],
                "regions": ["us-east-1"],
            }
        )
        assert response.status_code in [200, 202]
    
    def test_get_cloud_findings(self, client: TestClient):
        """Test getting cloud security findings."""
        response = client.get("/api/v1/cloud-security/findings")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)


class TestComplianceEndpoints:
    """Test suite for compliance endpoints."""
    
    def test_get_compliance_score(self, client: TestClient):
        """Test getting compliance score."""
        response = client.get("/api/v1/compliance/score?framework=pci_dss")
        assert response.status_code == 200
        data = response.json()
        assert "score" in data
        assert 0 <= data["score"] <= 100
    
    def test_generate_compliance_report(self, client: TestClient):
        """Test generating compliance report."""
        response = client.post(
            "/api/v1/compliance/report",
            json={
                "frameworks": ["pci_dss", "iso27001"],
                "format": "pdf",
            }
        )
        assert response.status_code in [200, 202]


class TestRiskEndpoints:
    """Test suite for risk intelligence endpoints."""
    
    def test_get_risk_score(self, client: TestClient):
        """Test getting risk score."""
        response = client.get("/api/v1/risk/score")
        assert response.status_code == 200
        data = response.json()
        assert "overall_score" in data
    
    def test_get_risk_heatmap(self, client: TestClient):
        """Test getting risk heatmap."""
        response = client.get("/api/v1/risk/heatmap")
        assert response.status_code == 200


class TestReportEndpoints:
    """Test suite for report generation endpoints."""
    
    def test_generate_executive_report(self, client: TestClient):
        """Test generating executive report."""
        response = client.post(
            "/api/v1/reports/executive",
            json={
                "assessment_id": str(uuid4()),
                "include_charts": True,
            }
        )
        assert response.status_code in [200, 202]
    
    def test_list_reports(self, client: TestClient):
        """Test listing generated reports."""
        response = client.get("/api/v1/reports")
        assert response.status_code == 200
        assert isinstance(response.json(), list)


class TestTimelineEndpoints:
    """Test suite for assessment timeline endpoints."""
    
    def test_get_assessment_timeline(self, client: TestClient):
        """Test getting assessment timeline."""
        assessment_id = str(uuid4())
        response = client.get(f"/api/v1/timeline/{assessment_id}")
        assert response.status_code in [200, 404]
    
    def test_get_trends(self, client: TestClient):
        """Test getting trends data."""
        response = client.get("/api/v1/trends?period=30d")
        assert response.status_code == 200


class TestErrorHandling:
    """Test suite for error handling."""
    
    def test_validation_error(self, client: TestClient):
        """Test validation error response."""
        response = client.post(
            "/api/v1/assessments",
            json={
                # Missing required fields
            }
        )
        assert response.status_code == 422
        data = response.json()
        assert "detail" in data
    
    def test_not_found_error(self, client: TestClient):
        """Test 404 error response."""
        response = client.get("/api/v1/assessments/invalid-uuid")
        assert response.status_code == 422
    
    def test_unauthorized_error(self, client: TestClient):
        """Test unauthorized response."""
        # Test with no auth header
        response = client.get("/api/v1/admin/users")
        assert response.status_code in [401, 404]


# Mark tests with pytest markers
pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.integration,
]

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
