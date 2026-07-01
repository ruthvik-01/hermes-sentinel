"""
Engineering Action Plan

Transforms security findings into actual engineering work.
Every finding becomes a story with tasks, dependencies, validation.

NOT recommendations - these are executable work items.

Example:
Cloud Team
├── Priority: Critical
├── Task: Move RDS into Private Subnet
├── Dependencies: Security Group Update
├── Validation: Connectivity test
├── Rollback: Restore Route Table
└── Estimated: 30 minutes

Every action plan is immediately actionable by engineering teams.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from uuid import UUID, uuid4

from ...domain.value_objects.assessment import SeverityLevel


class ActionStatus(str, Enum):
    """Status of engineering action."""
    PROPOSED = "proposed"
    APPROVED = "approved"
    IN_PROGRESS = "in_progress"
    IN_REVIEW = "in_review"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


class ActionPriority(str, Enum):
    """Action priority levels."""
    CRITICAL = "critical"  # Fix immediately
    HIGH = "high"  # Fix within sprint
    MEDIUM = "medium"  # Fix within month
    LOW = "low"  # Fix when convenient


class Difficulty(str, Enum):
    """Implementation difficulty."""
    TRIVIAL = "trivial"  # < 1 hour
    EASY = "easy"  # 1-4 hours
    MODERATE = "moderate"  # Half day
    COMPLEX = "complex"  # 1-2 days
    HARD = "hard"  # Week+


class TeamType(str, Enum):
    """Engineering team types."""
    FRONTEND = "frontend"
    BACKEND = "backend"
    API = "api"
    DATABASE = "database"
    CLOUD = "cloud"
    DEVOPS = "devops"
    SECURITY = "security"
    QA = "qa"
    MOBILE = "mobile"


class RequiredSkill(str, Enum):
    """Skills required for implementation."""
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    TERRAFORM = "terraform"
    KUBERNETES = "kubernetes"
    DOCKER = "docker"
    REACT = "react"
    NODE_JS = "node_js"
    PYTHON = "python"
    JAVA = "java"
    SQL = "sql"
    NETWORKING = "networking"
    CI_CD = "ci_cd"
    SECRETS_MGMT = "secrets_management"


@dataclass
class ImplementationTask:
    """
    Individual task within an action plan.
    
    These are units of work that can be
    assigned and tracked.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    priority: ActionPriority = ActionPriority.MEDIUM
    difficulty: Difficulty = Difficulty.EASY
    estimated_minutes: int = 60
    required_skills: List[RequiredSkill] = field(default_factory=list)
    team: TeamType = TeamType.SECURITY
    
    # Dependencies
    depends_on: List[UUID] = field(default_factory=list)
    blocks: List[UUID] = field(default_factory=list)
    
    # Instructions
    implementation_steps: List[str] = field(default_factory=list)
    code_changes: List[str] = field(default_factory=list)
    configuration_changes: List[str] = field(default_factory=list)
    documentation_required: bool = False
    
    # Validation
    validation_steps: List[str] = field(default_factory=list)
    rollback_steps: List[str] = field(default_factory=list)
    
    # References
    finding_ids: List[UUID] = field(default_factory=list)
    documentation_links: List[str] = field(default_factory=list)
    code_references: List[str] = field(default_factory=list)
    
    # Status
    status: ActionStatus = ActionStatus.PROPOSED
    assigned_to: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    notes: List[str] = field(default_factory=list)
    
    created_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class Story:
    """
    Engineering story derived from finding.
    
    A story represents one security fix
    covering all necessary tasks.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    acceptance_criteria: List[str] = field(default_factory=list)
    priority: ActionPriority = ActionPriority.MEDIUM
    team: TeamType = TeamType.SECURITY
    
    # Related
    finding_ids: List[UUID] = field(default_factory=list)
    story_points: int = 1
    epic: Optional[str] = None
    
    # Tasks
    tasks: List[ImplementationTask] = field(default_factory=list)
    
    # Impact
    risk_reduction: float = 0.0  # 0.0 - 1.0
    security_improvement: str = ""
    business_impact: str = ""
    
    # Timeline
    estimated_completion_minutes: int = 0
    sprint: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    target_completion: Optional[datetime] = None
    
    @property
    def task_count(self) -> int:
        return len(self.tasks)
    
    @property
    def total_estimated_minutes(self) -> int:
        return sum(t.estimated_minutes for t in self.tasks) or self.estimated_completion_minutes
    
    @property
    def is_blocked(self) -> bool:
        return any(t.status == ActionStatus.BLOCKED for t in self.tasks)
    
    @property
    def completion_percentage(self) -> float:
        if not self.tasks:
            return 0.0
        completed = sum(1 for t in self.tasks if t.status == ActionStatus.COMPLETED)
        return (completed / len(self.tasks)) * 100


@dataclass
class DependencyGraph:
    """
    Dependency graph between all stories and tasks.
    
    Enables critical path analysis and
    parallel work identification.
    """
    stories: Dict[UUID, Story] = field(default_factory=dict)
    tasks: Dict[UUID, ImplementationTask] = field(default_factory=dict)
    
    def find_circular_dependencies(self) -> List[List[UUID]]:
        """Find circular dependencies that would block execution."""
        # Tarjan's algorithm for SCC
        index_counter = [0]
        stack = []
        lowlinks = {}
        index = {}
        result = []
        
        def strongconnect(node: UUID):
            index[node] = index_counter[0]
            lowlinks[node] = index_counter[0]
            index_counter[0] += 1
            stack.append(node)
            
            task = self.tasks.get(node)
            if task:
                for successor in task.depends_on:
                    if successor not in index:
                        strongconnect(successor)
                        lowlinks[node] = min(lowlinks[node], lowlinks[successor])
                    elif successor in stack:
                        lowlinks[node] = min(lowlinks[node], index[successor])
            
            if lowlinks[node] == index[node]:
                connected_component = []
                while True:
                    successor = stack.pop()
                    connected_component.append(successor)
                    if successor == node:
                        break
                if len(connected_component) > 1:
                    result.append(connected_component)
        
        for task_id in self.tasks:
            if task_id not in index:
                strongconnect(task_id)
        
        return result
    
    def find_critical_path(self) -> List[UUID]:
        """Find the critical path - longest dependency chain."""
        memo: Dict[UUID, int] = {}
        path: Dict[UUID, List[UUID]] = {}
        
        def longest_path(node: UUID) -> int:
            if node in memo:
                return memo[node]
            
            task = self.tasks.get(node)
            if not task or not task.depends_on:
                memo[node] = 0
                path[node] = [node]
                return 0
            
            max_length = 0
            max_path = [node]
            
            for dep in task.depends_on:
                length = longest_path(dep)
                if length + 1 > max_length:
                    max_length = length + 1
                    max_path = path[dep] + [node]
            
            memo[node] = max_length
            path[node] = max_path
            return max_length
        
        # Find longest path from any root
        longest_overall = []
        for task_id in self.tasks:
            longest_path(task_id)
            if len(path.get(task_id, [])) > len(longest_overall):
                longest_overall = path[task_id]
        
        return longest_overall
    
    def get_parallelizable_work(self) -> List[List[UUID]]:
        """Group tasks that can be executed in parallel."""
        # Group by dependency level
        levels: Dict[int, List[UUID]] = {}
        visited: Set[UUID] = set()
        
        def get_level(node: UUID) -> int:
            if node in visited:
                return 0
            
            task = self.tasks.get(node)
            if not task or not task.depends_on:
                return 0
            
            visited.add(node)
            max_dep_level = max(get_level(dep) for dep in task.depends_on) if task.depends_on else -1
            return max_dep_level + 1
        
        for task_id in self.tasks:
            level = get_level(task_id)
            if level not in levels:
                levels[level] = []
            levels[level].append(task_id)
        
        return [levels[i] for i in sorted(levels.keys())]


@dataclass
class EngineeringActionPlan:
    """
    Complete engineering action plan.
    
    Transforms security findings into
    executable engineering work.
    """
    id: UUID = field(default_factory=uuid4)
    assessment_id: Optional[UUID] = None
    name: str = ""
    description: str = ""
    
    # Stories
    stories: List[Story] = field(default_factory=list)
    
    # Organization
    dependencies: DependencyGraph = field(default_factory=lambda: DependencyGraph())
    
    # Sprints
    suggested_sprint_count: int = 1
    sprint_distribution: Dict[str, List[UUID]] = field(default_factory=dict)
    
    # Metrics
    total_story_points: int = 0
    total_estimated_hours: float = 0.0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    
    # Risk
    total_risk_reduction: float = 0.0
    critical_path_risk: float = 0.0
    
    # Metadata
    generated_at: datetime = field(default_factory=datetime.utcnow)
    valid_until: Optional[datetime] = None
    version: int = 1
    
    @property
    def story_count(self) -> int:
        return len(self.stories)
    
    @property
    def task_count(self) -> int:
        return sum(s.task_count for s in self.stories)
    
    @property
    def completion_percentage(self) -> float:
        if not self.stories:
            return 0.0
        total = sum(s.completion_percentage for s in self.stories)
        return total / len(self.stories)
    
    @property
    def is_valid(self) -> bool:
        if self.valid_until and datetime.utcnow() > self.valid_until:
            return False
        return True
    
    def get_stories_by_team(self, team: TeamType) -> List[Story]:
        """Get all stories for a specific team."""
        return [s for s in self.stories if s.team == team]
    
    def get_critical_path(self) -> List[ImplementationTask]:
        """Get tasks on the critical path."""
        task_ids = self.dependencies.find_critical_path()
        return [self.dependencies.tasks[tid] for tid in task_ids if tid in self.dependencies.tasks]
    
    def calculate_velocity(self, completed_tasks: List[UUID]) -> float:
        """Calculate team velocity based on completed work."""
        completed_minutes = sum(
            self.dependencies.tasks[tid].estimated_minutes
            for tid in completed_tasks
            if tid in self.dependencies.tasks
        )
        return completed_minutes / 60.0 if completed_tasks else 0.0


class StoryGenerator:
    """
    AI-powered engineering story generator.
    
    Transforms security findings into
    actionable engineering work.
    """
    
    GENERATION_TEMPLATES: Dict[str, Dict[str, Any]] = {
        "missing_security_headers": {
            "title_template": "Security: Implement {header_name} Header",
            "description_template": "Add {header_name} security header to prevent {threat_type}",
            "team": TeamType.BACKEND,
            "difficulty": Difficulty.EASY,
            "estimated_minutes": 30,
            "acceptance_criteria": [
                "Header is present in all HTTP responses",
                "Header value follows security best practices",
                "Configuration is documented",
            ],
            "validation_steps": [
                "Check response headers contain the new header",
                "Verify header value with security scanner",
            ],
            "rollback_steps": [
                "Revert configuration file",
                "Restart web server",
            ],
        },
        "outdated_software": {
            "title_template": "Security: Update {software_name} to {target_version}",
            "description_template": "Upgrade {software_name} from {current_version} to {target_version} to address {cve_count} CVEs",
            "team": TeamType.DEVOPS,
            "difficulty": Difficulty.MODERATE,
            "estimated_minutes": 240,
            "acceptance_criteria": [
                "Software is running target version",
                "All functionality works correctly",
                "No regression in test suite",
            ],
            "validation_steps": [
                "Verify version in admin panel",
                "Run smoke tests",
                "Check security scan results",
            ],
            "rollback_steps": [
                "Restore from backup",
                "Revert to previous version",
                "Verify rollback success",
            ],
        },
        "insecure_configuration": {
            "title_template": "Security: Harden {service_name} Configuration",
            "description_template": "Fix {config_issue} configuration in {service_name}",
            "team": TeamType.DEVOPS,
            "difficulty": Difficulty.EASY,
            "estimated_minutes": 60,
            "acceptance_criteria": [
                "Configuration follows security baseline",
                "Service still functions correctly",
            ],
            "validation_steps": [
                "Run configuration scanner",
                "Manual verification of settings",
            ],
            "rollback_steps": [
                "Restore previous configuration",
                "Restart service",
            ],
        },
        "authentication_flaw": {
            "title_template": "Security: Fix Authentication {flaw_type}",
            "description_template": "Address {flaw_type} in authentication system",
            "team": TeamType.BACKEND,
            "difficulty": Difficulty.COMPLEX,
            "estimated_minutes": 480,
            "acceptance_criteria": [
                "Authentication works correctly",
                "Tests cover the fix",
                "Documentation updated",
            ],
            "validation_steps": [
                "Run authentication tests",
                "Manual pen test verification",
                "Code review by security team",
            ],
            "rollback_steps": [
                "Revert code changes",
                "Restore database if needed",
                "Verify system functionality",
            ],
        },
        "cloud_misconfiguration": {
            "title_template": "Cloud: Fix {resource_type} Security Configuration",
            "description_template": "Address {misconfiguration_type} in {resource_name}",
            "team": TeamType.CLOUD,
            "difficulty": Difficulty.EASY,
            "estimated_minutes": 30,
            "acceptance_criteria": [
                "Configuration follows cloud security best practices",
                "Resource still functions correctly",
                "Compliance check passes",
            ],
            "validation_steps": [
                "Run cloud security scanner",
                "Test resource functionality",
                "Verify compliance status",
            ],
            "rollback_steps": [
                "Restore previous terraform state",
                "Apply rollback configuration",
                "Verify rollback success",
            ],
        },
        "exposed_database": {
            "title_template": "Security: Secure {database_type} Database Access",
            "description_template": "Move {database_name} from public to private subnet",
            "team": TeamType.CLOUD,
            "difficulty": Difficulty.MODERATE,
            "estimated_minutes": 120,
            "acceptance_criteria": [
                "Database is in private subnet",
                "Applications can still connect",
                "No public access to database",
            ],
            "validation_steps": [
                "Verify subnet configuration",
                "Test application connectivity",
                "Confirm no public access",
            ],
            "rollback_steps": [
                "Restore previous security group rules",
                "Move database back to previous subnet",
                "Verify connectivity",
            ],
        },
    }
    
    def __init__(self):
        self.templates = self.GENERATION_TEMPLATES
    
    def generate_stories(
        self,
        findings: List[Dict[str, Any]],
        assessment_context: Dict[str, Any],
    ) -> List[Story]:
        """
        Generate engineering stories from findings.
        
        Args:
            findings: Security findings with metadata
            assessment_context: Assessment information
            
        Returns:
            List of engineering stories
        """
        stories = []
        
        for finding in findings:
            story = self._generate_story_for_finding(finding, assessment_context)
            if story:
                stories.append(story)
        
        # Deduplicate similar stories
        stories = self._deduplicate_stories(stories)
        
        # Add dependencies
        stories = self._add_story_dependencies(stories)
        
        return stories
    
    def _generate_story_for_finding(
        self,
        finding: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Optional[Story]:
        """Generate a story from a single finding."""
        category = finding.get("category", "")
        
        # Select template based on category
        template_key = self._match_template(finding)
        template = self.templates.get(template_key)
        
        if not template:
            # Generic story
            template = self._create_generic_template(finding)
        
        # Generate tasks
        tasks = self._generate_tasks_from_template(template, finding)
        
        # Calculate priority
        priority = self._calculate_priority(finding)
        
        # Calculate estimated completion
        total_minutes = sum(t.estimated_minutes for t in tasks)
        
        return Story(
            title=self._fill_template(template["title_template"], finding),
            description=self._fill_template(template["description_template"], finding),
            acceptance_criteria=template["acceptance_criteria"],
            priority=priority,
            team=template["team"],
            finding_ids=[finding.get("id")],
            story_points=self._calculate_story_points(template["difficulty"]),
            tasks=tasks,
            risk_reduction=finding.get("confidence", 0.5) * 0.1,
            security_improvement=f"Fix: {finding.get('title', '')}",
            business_impact=self._calculate_business_impact(finding),
            estimated_completion_minutes=total_minutes,
        )
    
    def _match_template(self, finding: Dict[str, Any]) -> str:
        """Match finding to story template."""
        title = finding.get("title", "").lower()
        
        if "header" in title or "csp" in title or "cors" in title:
            return "missing_security_headers"
        if "version" in title or "outdated" in title:
            return "outdated_software"
        if "configuration" in title or "misconfiguration" in title:
            return "insecure_configuration"
        if "auth" in title or "login" in title:
            return "authentication_flaw"
        if "cloud" in title or "aws" in title or "azure" in title:
            return "cloud_misconfiguration"
        if "database" in title or "sql" in title or "rds" in title:
            return "exposed_database"
        
        return "generic"
    
    def _create_generic_template(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Create generic template for unclassified findings."""
        return {
            "title_template": "Security: Fix {finding_title}",
            "description_template": "Address security issue: {finding_description}",
            "team": TeamType.SECURITY,
            "difficulty": Difficulty.MODERATE,
            "estimated_minutes": 120,
            "acceptance_criteria": [
                "Vulnerability is remediated",
                "Tests confirm fix",
                "Documentation updated",
            ],
            "validation_steps": [
                "Re-run security scan",
                "Verify no regression",
            ],
            "rollback_steps": [
                "Revert changes",
                "Verify system restores",
            ],
        }
    
    def _generate_tasks_from_template(
        self,
        template: Dict[str, Any],
        finding: Dict[str, Any],
    ) -> List[ImplementationTask]:
        """Generate tasks from template and finding."""
        tasks = []
        
        # Configuration task
        tasks.append(ImplementationTask(
            title=f"Update {template.get('team', 'system')} configuration",
            description=f"Apply security fix: {finding.get('title', '')}",
            priority=self._template_priority_to_action_priority(template["difficulty"]),
            difficulty=template["difficulty"],
            estimated_minutes=template["estimated_minutes"],
            team=template["team"],
            implementation_steps=[
                "Review current configuration",
                "Apply security fix",
                "Test changes",
            ],
            validation_steps=template["validation_steps"],
            rollback_steps=template["rollback_steps"],
            finding_ids=[finding.get("id")],
        ))
        
        # Add testing task for complex changes
        if template["difficulty"] in [Difficulty.COMPLEX, Difficulty.HARD]:
            tasks.append(ImplementationTask(
                title="Security test the fix",
                description=f"Verify {finding.get('title', 'fix')} is resolved",
                priority=ActionPriority.HIGH,
                difficulty=Difficulty.EASY,
                estimated_minutes=60,
                team=template["team"],
                implementation_steps=[
                    "Run security tests",
                    "Verify fix is effective",
                    "Document test results",
                ],
                validation_steps=template["validation_steps"],
                depends_on=[tasks[0].id],
            ))
        
        return tasks
    
    def _calculate_priority(self, finding: Dict[str, Any]) -> ActionPriority:
        """Calculate action priority from finding severity."""
        severity = finding.get("severity", "MEDIUM").upper()
        confidence = finding.get("confidence", 0.5)
        
        if severity == "CRITICAL" or (severity == "HIGH" and confidence > 0.8):
            return ActionPriority.CRITICAL
        elif severity == "HIGH":
            return ActionPriority.HIGH
        elif severity == "MEDIUM":
            return ActionPriority.MEDIUM
        else:
            return ActionPriority.LOW
    
    def _calculate_story_points(self, difficulty: Difficulty) -> int:
        """Convert difficulty to story points."""
        mapping = {
            Difficulty.TRIVIAL: 1,
            Difficulty.EASY: 2,
            Difficulty.MODERATE: 3,
            Difficulty.COMPLEX: 5,
            Difficulty.HARD: 8,
        }
        return mapping.get(difficulty, 3)
    
    def _calculate_business_impact(self, finding: Dict[str, Any]) -> str:
        """Calculate business impact statement."""
        severity = finding.get("severity", "MEDIUM")
        title = finding.get("title", "")
        
        if severity == "CRITICAL":
            return f"Critical: {title} poses immediate security risk"
        elif severity == "HIGH":
            return f"High: {title} could compromise security"
        else:
            return f"Medium: {title} represents security debt"
    
    def _fill_template(self, template: str, finding: Dict[str, Any]) -> str:
        """Fill in template with finding data."""
        return template.format(
            finding_title=finding.get("title", "finding"),
            finding_description=finding.get("description", ""),
            header_name="Security Header",
            software_name="Software",
            target_version="latest",
            service_name="service",
            database_type="PostgreSQL",
            resource_type="resource",
        )
    
    def _template_priority_to_action_priority(self, difficulty: Difficulty) -> ActionPriority:
        """Convert template difficulty to action priority."""
        mapping = {
            Difficulty.TRIVIAL: ActionPriority.LOW,
            Difficulty.EASY: ActionPriority.MEDIUM,
            Difficulty.MODERATE: ActionPriority.HIGH,
            Difficulty.COMPLEX: ActionPriority.HIGH,
            Difficulty.HARD: ActionPriority.CRITICAL,
        }
        return mapping.get(difficulty, ActionPriority.MEDIUM)
    
    def _deduplicate_stories(self, stories: List[Story]) -> List[Story]:
        """Deduplicate similar stories."""
        seen: Dict[str, Story] = {}
        unique: List[Story] = []
        
        for story in stories:
            key = story.title.lower().strip()
            if key in seen:
                # Merge into existing story
                existing = seen[key]
                existing.finding_ids.extend(story.finding_ids)
                existing.tasks.extend(story.tasks)
            else:
                seen[key] = story
                unique.append(story)
        
        return unique
    
    def _add_story_dependencies(self, stories: List[Story]) -> List[Story]:
        """Add dependencies between stories based on teams and logic."""
        # Cloud stories often depend on DevOps stories
        # Backend stories often depend on Database stories
        
        for story in stories:
            for other in stories:
                if story.id == other.id:
                    continue
                
                # Infrastructure before application
                if story.team == TeamType.DEVOPS and other.team == TeamType.CLOUD:
                    for task in other.tasks:
                        task.depends_on.extend([t.id for t in story.tasks])
                
                # Database before backend
                if story.team == TeamType.DATABASE and other.team == TeamType.BACKEND:
                    for task in other.tasks:
                        task.depends_on.extend([t.id for t in story.tasks])
        
        return stories


class ActionPlanBuilder:
    """
    Builder for complete engineering action plans.
    
    Orchestrates story generation and
    plan assembly.
    """
    
    def __init__(self):
        self.story_generator = StoryGenerator()
    
    def build_plan(
        self,
        findings: List[Dict[str, Any]],
        assessment_id: UUID,
        target: str,
    ) -> EngineeringActionPlan:
        """
        Build complete action plan from findings.
        
        Args:
            findings: Security findings
            assessment_id: Assessment reference
            target: Assessment target
            
        Returns:
            Complete action plan
        """
        # Build stories
        stories = self.story_generator.generate_stories(
            findings,
            {"assessment_id": str(assessment_id), "target": target},
        )
        
        # Build dependencies
        dependencies = DependencyGraph()
        for story in stories:
            dependencies.stories[story.id] = story
            for task in story.tasks:
                dependencies.tasks[task.id] = task
        
        # Check for circular dependencies
        circular = dependencies.find_circular_dependencies()
        if circular:
            print(f"Warning: {len(circular)} circular dependencies found")
        
        # Calculate metrics
        total_points = sum(s.story_points for s in stories)
        total_hours = sum(s.total_estimated_minutes for s in stories) / 60.0
        
        critical = sum(1 for s in stories if s.priority == ActionPriority.CRITICAL)
        high = sum(1 for s in stories if s.priority == ActionPriority.HIGH)
        medium = sum(1 for s in stories if s.priority == ActionPriority.MEDIUM)
        low = sum(1 for s in stories if s.priority == ActionPriority.LOW)
        
        # Distribute across sprints (2 week sprints)
        sprint_capacity = 60  # Hours per sprint
        sprint_distribution = self._distribute_to_sprints(stories, sprint_capacity)
        
        return EngineeringActionPlan(
            assessment_id=assessment_id,
            name=f"Action Plan for {target}",
            description=f"Engineering work generated from {len(findings)} security findings",
            stories=stories,
            dependencies=dependencies,
            suggested_sprint_count=len(sprint_distribution),
            sprint_distribution=sprint_distribution,
            total_story_points=total_points,
            total_estimated_hours=total_hours,
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            total_risk_reduction=sum(s.risk_reduction for s in stories),
        )
    
    def _distribute_to_sprints(
        self,
        stories: List[Story],
        capacity: int,
    ) -> Dict[str, List[UUID]]:
        """Distribute stories across sprints based on capacity."""
        # Priority scheduling: critical/high first
        sorted_stories = sorted(
            stories,
            key=lambda s: (
                0 if s.priority == ActionPriority.CRITICAL else
                1 if s.priority == ActionPriority.HIGH else
                2 if s.priority == ActionPriority.MEDIUM else 3,
                s.story_points,
            ),
        )
        
        distribution: Dict[str, List[UUID]] = {}
        current_sprint = 1
        current_hours = 0.0
        
        for story in sorted_stories:
            story_hours = story.total_estimated_minutes / 60.0
            
            if current_hours + story_hours > capacity:
                current_sprint += 1
                current_hours = 0.0
            
            sprint_key = f"Sprint {current_sprint}"
            if sprint_key not in distribution:
                distribution[sprint_key] = []
            
            distribution[sprint_key].append(story.id)
            story.sprint = sprint_key
            current_hours += story_hours
        
        return distribution
