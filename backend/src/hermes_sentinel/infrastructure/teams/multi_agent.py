"""
Multi-Agent Assessment Architecture

Hermes becomes the orchestrator of independent AI assessment teams.
Each team owns its prompts, reasoning, tools, and outputs.
Teams communicate through domain events - no direct coupling.

Key Principles:
- Event-driven communication
- Independent team execution
- Async parallel processing
- Confidence-based results
- Extensible team registration
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Type
from uuid import UUID, uuid4
import asyncio

from ...domain.entities.assessment import Assessment, AssessmentStatus
from ...domain.value_objects.assessment import SeverityLevel
from ...evidence.evidence_vault import EvidenceItem, EvidenceVault


class TeamType(str, Enum):
    """Assessment team types."""
    DISCOVERY = "discovery"
    FRONTEND = "frontend"
    BACKEND = "backend"
    API_SECURITY = "api_security"
    DATABASE = "database"
    CLOUD = "cloud"
    DEVOPS = "devops"
    RISK = "risk"
    ARCHITECTURE = "architecture"
    REPORTING = "reporting"


class TeamStatus(str, Enum):
    """Team execution status."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class DomainEvent:
    """
    Domain event for team communication.
    
    Teams communicate exclusively through events.
    No direct method calls between teams.
    """
    event_id: UUID = field(default_factory=uuid4)
    event_type: str = ""
    source_team: Optional[TeamType] = None
    target_team: Optional[TeamType] = None
    assessment_id: Optional[UUID] = None
    payload: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    correlation_id: Optional[UUID] = None


class AssessmentTeam(ABC):
    """
    Abstract base class for assessment teams.
    
    Each team is an independent AI agent with:
    - Own prompts and reasoning
    - Own tool selection
    - Own confidence scoring
    - Event-based communication
    """
    
    team_type: TeamType
    name: str
    description: str
    prerequisite_teams: List[TeamType] = field(default_factory=list)
    tools_available: List[str] = field(default_factory=list)
    estimated_duration: int = 300  # seconds
    
    def __init__(
        self,
        evidence_vault: EvidenceVault,
        event_bus: EventBus,
    ):
        self.evidence_vault = evidence_vault
        self.event_bus = event_bus
        self.id = uuid4()
        self.status = TeamStatus.PENDING
        self.results: List[Dict[str, Any]] = []
        self.findings: List[Dict[str, Any]] = []
        self._event_handlers: Dict[str, Callable] = {}
        self._register_event_handlers()
    
    def _register_event_handlers(self) -> None:
        """Register handlers for events this team cares about."""
        pass
    
    @abstractmethod
    async def execute(
        self,
        assessment_id: UUID,
        target: str,
        context: Dict[str, Any],
    ) -> TeamResult:
        """
        Execute team assessment.
        
        This is the team's AI reasoning and execution.
        Each team implements its own intelligence here.
        
        Args:
            assessment_id: Assessment being executed
            target: Target URL/system
            context: Results from prerequisite teams
            
        Returns:
            TeamResult with findings and confidence
        """
        pass
    
    @abstractmethod
    async def analyze_results(
        self,
        tool_results: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        AI analysis of tool results.
        
        Transform raw tool output into structured findings
        with reasoning and confidence scores.
        """
        pass
    
    async def _select_tools(
        self,
        target: str,
        capabilities: Dict[str, Any],
    ) -> List[str]:
        """
        AI tool selection based on target and capabilities.
        
        Returns:
            List of tool names to execute
        """
        # Override in subclasses for intelligent selection
        return self.tools_available[:3]  # Default: use first 3
    
    async def _evaluate_confidence(
        self,
        evidence: List[EvidenceItem],
    ) -> float:
        """
        Calculate confidence in team findings.
        
        Based on:
        - Evidence quality
        - Corroboration
        - Tool reliability
        - Result consistency
        """
        if not evidence:
            return 0.0
        
        # Base confidence from evidence vault
        scores = [e.confidence for e in evidence]
        base_confidence = sum(scores) / len(scores)
        
        # Boost for corroborated evidence
        corroborated = sum(1 for e in evidence if e.corroborated_by)
        boost = corroborated * 0.1
        
        return min(1.0, base_confidence + boost)
    
    def emit_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        target_team: Optional[TeamType] = None,
    ) -> None:
        """
        Emit domain event.
        
        This is the only way teams communicate.
        """
        event = DomainEvent(
            event_type=event_type,
            source_team=self.team_type,
            target_team=target_team,
            payload=payload,
        )
        self.event_bus.publish(event)
    
    def subscribe_to_event(
        self,
        event_type: str,
        handler: Callable[[DomainEvent], None],
    ) -> None:
        """Subscribe to events from other teams."""
        self._event_handlers[event_type] = handler
        self.event_bus.subscribe(event_type, self.team_type, handler)


@dataclass
class TeamResult:
    """
    Result from team execution.
    
    Contains findings, evidence, and team confidence.
    """
    team_type: TeamType
    assessment_id: UUID
    status: TeamStatus
    findings: List[Dict[str, Any]] = field(default_factory=list)
    evidence_ids: List[UUID] = field(default_factory=list)
    confidence: float = 0.0
    reasoning: str = ""
    execution_time_ms: int = 0
    tools_used: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))


class EventBus:
    """
    Event bus for team communication.
    
    Decouples teams through pub/sub messaging.
    """
    
    def __init__(self):
        self._subscribers: Dict[str, List[tuple[TeamType, Callable]]] = {}
        self._history: List[DomainEvent] = []
    
    def subscribe(
        self,
        event_type: str,
        team_type: TeamType,
        handler: Callable[[DomainEvent], None],
    ) -> None:
        """Subscribe team to event type."""
        if event_type not in self._subscribers:
            self._subscribers[event_type] = []
        self._subscribers[event_type].append((team_type, handler))
    
    def publish(self, event: DomainEvent) -> None:
        """Publish event to all subscribers."""
        self._history.append(event)
        
        handlers = self._subscribers.get(event.event_type, [])
        
        # Filter by target team if specified
        for team_type, handler in handlers:
            if event.target_team is None or event.target_team == team_type:
                try:
                    handler(event)
                except Exception as e:
                    # Log but don't break event bus
                    print(f"Event handler error: {e}")
    
    def get_history(
        self,
        assessment_id: Optional[UUID] = None,
        event_type: Optional[str] = None,
    ) -> List[DomainEvent]:
        """Get event history with optional filters."""
        events = self._history
        
        if assessment_id:
            events = [e for e in events if e.assessment_id == assessment_id]
        
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        
        return events


class MultiAgentOrchestrator:
    """
    Orchestrates multi-team assessment execution.
    
    Manages team lifecycle, dependencies, and coordination.
    """
    
    def __init__(self, evidence_vault: EvidenceVault):
        self.evidence_vault = evidence_vault
        self.event_bus = EventBus()
        self._teams: Dict[TeamType, AssessmentTeam] = {}
        self._execution_order: List[TeamType] = []
    
    def register_team(self, team: AssessmentTeam) -> None:
        """
        Register assessment team.
        
        Teams are registered, not hardcoded.
        Enables plugin extensions.
        """
        self._teams[team.team_type] = team
    
    async def execute_assessment(
        self,
        assessment: Assessment,
        plan: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Execute multi-team assessment.
        
        Coordinates all teams based on assessment plan.
        Respects dependencies.
        
        Args:
            assessment: Assessment to execute
            plan: Assessment plan with module selection
            
        Returns:
            Complete assessment results
        """
        assessment_id = assessment.id
        target = assessment.target
        
        # Determine execution order from plan
        execution_phases = self._build_execution_order(plan)
        
        all_results: Dict[TeamType, TeamResult] = {}
        context: Dict[str, Any] = {"target": target, "plan": plan}
        
        for phase_teams in execution_phases:
            # Execute teams in phase in parallel
            phase_results = await self._execute_phase(
                assessment_id,
                phase_teams,
                target,
                context,
            )
            
            all_results.update(phase_results)
            
            # Update context for next phase
            for team_type, result in phase_results.items():
                context[f"{team_type.value}_results"] = result
        
        return {
            "assessment_id": str(assessment_id),
            "target": target,
            "team_results": {
                tt.value: self._result_to_dict(r) for tt, r in all_results.items()
            },
            "total_findings": sum(len(r.findings) for r in all_results.values()),
            "avg_confidence": sum(r.confidence for r in all_results.values()) / len(all_results) if all_results else 0,
            "event_count": len(self.event_bus.get_history(assessment_id)),
        }
    
    def _build_execution_order(
        self,
        plan: Dict[str, Any],
    ) -> List[List[TeamType]]:
        """
        Build phased execution order respecting dependencies.
        
        Returns list of phases, each phase can execute in parallel.
        """
        # Simple dependency model
        # Phase 1: Discovery
        # Phase 2: Frontend, Backend, API, Database (after discovery)
        # Phase 3: Cloud, DevOps (after infra discovery)
        # Phase 4: Risk, Architecture (after all assessments)
        # Phase 5: Reporting (after all analysis)
        
        return [
            [TeamType.DISCOVERY],
            [TeamType.FRONTEND, TeamType.BACKEND, TeamType.API_SECURITY, TeamType.DATABASE],
            [TeamType.CLOUD, TeamType.DEVOPS],
            [TeamType.RISK, TeamType.ARCHITECTURE],
            [TeamType.REPORTING],
        ]
    
    async def _execute_phase(
        self,
        assessment_id: UUID,
        team_types: List[TeamType],
        target: str,
        context: Dict[str, Any],
    ) -> Dict[TeamType, TeamResult]:
        """Execute a phase of teams in parallel."""
        tasks = []
        
        for team_type in team_types:
            if team_type in self._teams:
                team = self._teams[team_type]
                task = self._execute_team_with_error_handling(
                    team, assessment_id, target, context
                )
                tasks.append((team_type, task))
        
        results = {}
        
        # Execute in parallel with gather
        team_executions = [task for _, task in tasks]
        team_results = await asyncio.gather(*team_executions, return_exceptions=True)
        
        for (team_type, _), result in zip(tasks, team_results):
            if isinstance(result, Exception):
                results[team_type] = TeamResult(
                    team_type=team_type,
                    assessment_id=assessment_id,
                    status=TeamStatus.FAILED,
                    errors=[str(result)],
                )
            else:
                results[team_type] = result
        
        return results
    
    async def _execute_team_with_error_handling(
        self,
        team: AssessmentTeam,
        assessment_id: UUID,
        target: str,
        context: Dict[str, Any],
    ) -> TeamResult:
        """Execute team with error handling."""
        try:
            import time
            start = time.time()
            
            result = await team.execute(assessment_id, target, context)
            
            result.execution_time_ms = int((time.time() - start) * 1000)
            return result
            
        except Exception as e:
            return TeamResult(
                team_type=team.team_type,
                assessment_id=assessment_id,
                status=TeamStatus.FAILED,
                errors=[str(e)],
            )
    
    def _result_to_dict(self, result: TeamResult) -> Dict[str, Any]:
        """Convert team result to dictionary."""
        return {
            "team_type": result.team_type.value,
            "status": result.status.value,
            "findings_count": len(result.findings),
            "confidence": result.confidence,
            "reasoning": result.reasoning,
            "execution_time_ms": result.execution_time_ms,
            "tools_used": result.tools_used,
            "timestamp": result.timestamp.isoformat(),
        }
