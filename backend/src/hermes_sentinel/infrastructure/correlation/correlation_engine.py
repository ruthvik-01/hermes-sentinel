"""
Finding Correlation Engine

Transforms isolated findings into correlated attack chains.
Hermes merges related findings instead of producing duplicates.

Example Chain:
Open Port → Nginx Detected → Old Version → CVE Known → Auth Flaw → Cloud Exposure

Output:
One correlated finding with attack path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

from ...domain.value_objects.assessment import SeverityLevel


class CorrelationType(str, Enum):
    """Types of finding correlations."""
    CAUSES = "causes"  # A causes B
    ENABLES = "enables"  # A enables B
    INDICATES = "indicates"  # A indicates presence of B
    AMPLIFIES = "amplifies"  # A amplifies impact of B
    PRECEDES = "precedes"  # A precedes B in chain
    CORROBORATES = "corroborates"  # A confirms B


class AttackStage(str, Enum):
    """Stages in an attack chain."""
    RECONNAISSANCE = "reconnaissance"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


@dataclass
class FindingNode:
    """
    A finding in the correlation graph.
    
    Represents one security finding with relationships to others.
    """
    id: UUID
    original_finding_id: UUID
    title: str
    description: str
    severity: SeverityLevel
    category: str
    evidence_ids: List[UUID]
    confidence: float
    attack_stage: Optional[AttackStage] = None
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    owasp_category: Optional[str] = None
    technical_details: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))


@dataclass
class FindingEdge:
    """
    Relationship between two findings.
    
    Represents correlation type and strength.
    """
    source_id: UUID
    target_id: UUID
    correlation_type: CorrelationType
    confidence: float
    reasoning: str = ""
    evidence: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))


@dataclass
class AttackChain:
    """
    Complete attack chain from correlated findings.
    
    Represents the path an attacker could take.
    """
    id: UUID = field(default_factory=uuid4)
    name: str = ""
    description: str = ""
    findings: List[FindingNode] = field(default_factory=list)
    edges: List[FindingEdge] = field(default_factory=list)
    entry_point: Optional[FindingNode] = None
    critical_path: List[UUID] = field(default_factory=list)
    total_confidence: float = 0.0
    severity: SeverityLevel = SeverityLevel.MEDIUM
    estimated_likelihood: float = 0.0
    business_impact: str = ""
    remediation_complexity: str = ""
    time_to_exploit: Optional[str] = None
    affected_assets: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.total_confidence = max(0.0, min(1.0, self.total_confidence))
        self.estimated_likelihood = max(0.0, min(1.0, self.estimated_likelihood))
    
    @property
    def finding_count(self) -> int:
        return len(self.findings)
    
    @property
    def has_known_cve(self) -> bool:
        return any(f.cve_id for f in self.findings)
    
    @property
    def attack_stages(self) -> List[AttackStage]:
        return sorted(
            set(f.attack_stage for f in self.findings if f.attack_stage),
            key=lambda s: list(AttackStage).index(s)
        )
    
    def get_path_description(self) -> str:
        """Generate human-readable attack path."""
        if not self.critical_path:
            return "No critical path identified"
        
        # Build path description
        path_items = []
        for finding_id in self.critical_path:
            finding = next((f for f in self.findings if f.id == finding_id), None)
            if finding:
                path_items.append(f"{finding.attack_stage.value if finding.attack_stage else 'unknown'}: {finding.title}")
        
        return " → ".join(path_items)


@dataclass
class CorrelatedFinding:
    """
    Final correlated finding output.
    
    Merges related findings into one comprehensive finding.
    """
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    severity: SeverityLevel = SeverityLevel.MEDIUM
    original_findings: List[UUID] = field(default_factory=list)
    attack_chains: List[AttackChain] = field(default_factory=list)
    primary_finding: Optional[FindingNode] = None
    root_cause: str = ""
    impact: str = ""
    likelihood: float = 0.0
    evidence_summary: str = ""
    confidence: float = 0.0
    owner_team: Optional[str] = None
    priority: int = 100
    tags: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        self.confidence = max(0.0, min(1.0, self.confidence))
        self.likelihood = max(0.0, min(1.0, self.likelihood))


class CorrelationRule:
    """
    Rule for correlating findings.
    
    Defines when two findings should be correlated.
    """
    
    def __init__(
        self,
        name: str,
        source_category: str,
        target_category: str,
        correlation_type: CorrelationType,
        confidence_boost: float = 0.2,
        conditions: Optional[List[callable]] = None,
    ):
        self.name = name
        self.source_category = source_category
        self.target_category = target_category
        self.correlation_type = correlation_type
        self.confidence_boost = confidence_boost
        self.conditions = conditions or []
    
    def applies_to(
        self,
        source: FindingNode,
        target: FindingNode,
    ) -> bool:
        """Check if rule applies to finding pair."""
        if source.category != self.source_category:
            return False
        if target.category != self.target_category:
            return False
        
        # Check custom conditions
        for condition in self.conditions:
            if not condition(source, target):
                return False
        
        return True
    
    def calculate_confidence(
        self,
        source: FindingNode,
        target: FindingNode,
    ) -> float:
        """Calculate correlation confidence."""
        base = min(source.confidence, target.confidence)
        return min(1.0, base + self.confidence_boost)


class CorrelationEngine:
    """
    AI-powered finding correlation engine.
    
    Transforms isolated findings into attack chains.
    Merges duplicates. Identifies root causes.
    """
    
    # Default correlation rules
    DEFAULT_RULES: List[CorrelationRule] = [
        # Network exposure enables attacks
        CorrelationRule(
            name="open_port_enables_access",
            source_category="network_exposure",
            target_category="service_detection",
            correlation_type=CorrelationType.ENABLES,
            confidence_boost=0.3,
        ),
        # Old versions have known vulnerabilities
        CorrelationRule(
            name="version_indicates_vulnerability",
            source_category="service_detection",
            target_category="vulnerability",
            correlation_type=CorrelationType.INDICATES,
            confidence_boost=0.4,
        ),
        # Known CVE enables exploitation
        CorrelationRule(
            name="cve_enables_exploit",
            source_category="vulnerability",
            target_category="exploitation_path",
            correlation_type=CorrelationType.ENABLES,
            confidence_boost=0.5,
        ),
        # Auth flaw amplifies impact
        CorrelationRule(
            name="auth_amplifies_impact",
            source_category="authentication",
            target_category="data_exposure",
            correlation_type=CorrelationType.AMPLIFIES,
            confidence_boost=0.4,
        ),
        # Cloud exposure enables lateral movement
        CorrelationRule(
            name="cloud_exposure_enables_lateral",
            source_category="cloud_exposure",
            target_category="lateral_movement",
            correlation_type=CorrelationType.ENABLES,
            confidence_boost=0.35,
        ),
        # Web exposure precedes injection
        CorrelationRule(
            name="web_exposes_to_injection",
            source_category="web_exposure",
            target_category="injection",
            correlation_type=CorrelationType.PRECEDES,
            confidence_boost=0.3,
        ),
        # Header issue corroborates security_config
        CorrelationRule(
            name="security_misconfiguration",
            source_category="security_headers",
            target_category="security_configuration",
            correlation_type=CorrelationType.CORROBORATES,
            confidence_boost=0.2,
        ),
    ]
    
    def __init__(self, rules: Optional[List[CorrelationRule]] = None):
        self.rules = rules or self.DEFAULT_RULES
        self._correlation_cache: Dict[Tuple[UUID, UUID], FindingEdge] = {}
    
    def correlate_findings(
        self,
        findings: List[FindingNode],
    ) -> CorrelationResult:
        """
        Correlate findings into attack chains.
        
        Args:
            findings: Raw findings from assessment teams
            
        Returns:
            CorrelationResult with merged findings and chains
        """
        # Step 1: Build correlation graph
        graph = self._build_correlation_graph(findings)
        
        # Step 2: Identify attack chains
        chains = self._identify_attack_chains(graph, findings)
        
        # Step 3: Merge related findings
        correlated = self._merge_correlated_findings(graph, chains, findings)
        
        # Step 4: Identify root causes
        for finding in correlated:
            finding.root_cause = self._identify_root_cause(finding, chains)
        
        return CorrelationResult(
            correlated_findings=correlated,
            attack_chains=chains,
            graph_edges=graph,
            duplicates_removed=self._count_duplicates(findings),
            total_findings=len(findings),
        )
    
    def _build_correlation_graph(
        self,
        findings: List[FindingNode],
    ) -> List[FindingEdge]:
        """Build graph of finding correlations."""
        edges = []
        
        for i, source in enumerate(findings):
            for target in findings[i+1:]:
                # Check all rules
                for rule in self.rules:
                    if rule.applies_to(source, target):
                        confidence = rule.calculate_confidence(source, target)
                        
                        edge = FindingEdge(
                            source_id=source.id,
                            target_id=target.id,
                            correlation_type=rule.correlation_type,
                            confidence=confidence,
                            reasoning=f"Rule: {rule.name} - {source.category} {rule.correlation_type.value} {target.category}",
                        )
                        edges.append(edge)
                        self._correlation_cache[(source.id, target.id)] = edge
                        break  # First matching rule wins
                    
                    # Check reverse direction
                    if rule.applies_to(target, source):
                        # Reverse correlation type
                        reversed_type = self._reverse_correlation(rule.correlation_type)
                        confidence = rule.calculate_confidence(target, source)
                        
                        edge = FindingEdge(
                            source_id=target.id,
                            target_id=source.id,
                            correlation_type=reversed_type,
                            confidence=confidence,
                            reasoning=f"Rule: {rule.name} - {target.category} {reversed_type.value} {source.category}",
                        )
                        edges.append(edge)
                        self._correlation_cache[(target.id, source.id)] = edge
                        break
        
        return edges
    
    def _reverse_correlation(self, corr_type: CorrelationType) -> CorrelationType:
        """Get reverse correlation type."""
        # Some correlations are directional
        reversals = {
            CorrelationType.CAUSES: CorrelationType.INDICATES,
            CorrelationType.ENABLES: CorrelationType.INDICATES,
            CorrelationType.PRECEDES: CorrelationType.INDICATES,
        }
        return reversals.get(corr_type, CorrelationType.INDICATES)
    
    def _identify_attack_chains(
        self,
        edges: List[FindingEdge],
        findings: List[FindingNode],
    ) -> List[AttackChain]:
        """Identify attack chains from correlation graph."""
        chains = []
        
        # Build adjacency list
        adjacency: Dict[UUID, List[FindingEdge]] = {}
        for edge in edges:
            if edge.source_id not in adjacency:
                adjacency[edge.source_id] = []
            adjacency[edge.source_id].append(edge)
        
        # Find chains starting from entry points
        entry_points = self._find_entry_points(findings, adjacency)
        
        for entry in entry_points:
            chain_findings = [entry]
            chain_edges = []
            current = entry.id
            visited = {current}
            
            # Walk the chain
            while current in adjacency:
                # Get strongest next step
                next_edges = [
                    e for e in adjacency[current]
                    if e.target_id not in visited
                ]
                
                if not next_edges:
                    break
                
                # Pick highest confidence edge
                next_edge = max(next_edges, key=lambda e: e.confidence)
                
                chain_edges.append(next_edge)
                next_finding = next(f for f in findings if f.id == next_edge.target_id)
                chain_findings.append(next_finding)
                
                visited.add(next_edge.target_id)
                current = next_edge.target_id
            
            if len(chain_findings) >= 2:  # Minimum chain length
                chain = AttackChain(
                    name=f"Attack chain from {entry.title}",
                    description=self._generate_chain_description(chain_findings),
                    findings=chain_findings,
                    edges=chain_edges,
                    entry_point=entry,
                    critical_path=[f.id for f in chain_findings],
                    total_confidence=min(e.confidence for e in chain_edges) if chain_edges else 0.5,
                    severity=max((f.severity for f in chain_findings), key=lambda s: list(SeverityLevel).index(s)),
                    estimated_likelihood=sum(f.confidence for f in chain_findings) / len(chain_findings),
                )
                chains.append(chain)
        
        return chains
    
    def _find_entry_points(
        self,
        findings: List[FindingNode],
        adjacency: Dict[UUID, List[FindingEdge]],
    ) -> List[FindingNode]:
        """Find potential attack entry points."""
        entry_points = []
        
        # Entry points have no incoming edges
        all_targets = set()
        for edges in adjacency.values():
            for edge in edges:
                all_targets.add(edge.target_id)
        
        for finding in findings:
            if finding.id not in all_targets:
                # This is an entry point
                if finding.attack_stage in [
                    AttackStage.RECONNAISSANCE,
                    AttackStage.INITIAL_ACCESS,
                ]:
                    entry_points.append(finding)
        
        return entry_points or [findings[0]] if findings else []
    
    def _merge_correlated_findings(
        self,
        edges: List[FindingEdge],
        chains: List[AttackChain],
        findings: List[FindingNode],
    ) -> List[CorrelatedFinding]:
        """Merge correlated findings into comprehensive findings."""
        correlated = []
        
        # Group findings by connected components
        components = self._find_connected_components(edges, findings)
        
        for component, component_findings in components.items():
            if len(component_findings) == 1:
                # Single finding - no correlation needed
                finding = component_findings[0]
                correlated.append(CorrelatedFinding(
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    original_findings=[finding.original_finding_id],
                    primary_finding=finding,
                    confidence=finding.confidence,
                ))
            else:
                # Multiple correlated findings
                title = self._generate_correlated_title(component_findings)
                description = self._generate_correlated_description(component_findings, edges)
                
                # Find chains for this component
                component_chains = [
                    c for c in chains
                    if all(f.id in [n.id for n in component_findings] for f in c.findings)
                ]
                
                correlated.append(CorrelatedFinding(
                    title=title,
                    description=description,
                    severity=max((f.severity for f in component_findings), key=lambda s: list(SeverityLevel).index(s)),
                    original_findings=[f.original_finding_id for f in component_findings],
                    attack_chains=component_chains,
                    primary_finding=component_findings[0],
                    confidence=sum(f.confidence for f in component_findings) / len(component_findings),
                    owner_team=self._determine_owner_team(component_findings),
                ))
        
        return correlated
    
    def _find_connected_components(
        self,
        edges: List[FindingEdge],
        findings: List[FindingNode],
    ) -> Dict[str, List[FindingNode]]:
        """Find connected components in correlation graph."""
        # Union-Find algorithm
        parent: Dict[UUID, UUID] = {f.id: f.id for f in findings}
        
        def find(x: UUID) -> UUID:
            if parent[x] != x:
                parent[x] = find(parent[x])
            return parent[x]
        
        def union(x: UUID, y: UUID) -> None:
            parent[find(x)] = find(y)
        
        for edge in edges:
            union(edge.source_id, edge.target_id)
        
        # Group by component root
        components: Dict[UUID, List[FindingNode]] = {}
        for finding in findings:
            root = find(finding.id)
            if root not in components:
                components[root] = []
            components[root].append(finding)
        
        return {str(k): v for k, v in components.items()}
    
    def _identify_root_cause(
        self,
        finding: CorrelatedFinding,
        chains: List[AttackChain],
    ) -> str:
        """AI analysis to identify root cause."""
        if not finding.attack_chains:
            return "Root cause could not be determined - insufficient correlation data"
        
        # Look at entry point of primary chain
        primary_chain = finding.attack_chains[0]
        if primary_chain.entry_point:
            entry = primary_chain.entry_point
            
            # Analyze based on category
            root_cause_patterns = {
                "insecure_configuration": "Misconfiguration in infrastructure settings",
                "missing_patch": "Outdated software version with known vulnerabilities",
                "design_flaw": "Architecture design weakness",
                "implementation_error": "Coding error or logic flaw",
                "deployment_issue": "Deployment or CI/CD misconfiguration",
            }
            
            return f"{entry.title} - {root_cause_patterns.get('insecure_configuration', 'Security control deficiency')}"
        
        return "Multiple contributing factors identified"
    
    def _determine_owner_team(self, findings: List[FindingNode]) -> Optional[str]:
        """Determine which team should own the finding."""
        # Count by implied team from category
        team_scores: Dict[str, int] = {}
        
        for finding in findings:
            if "cloud" in finding.category.lower():
                team_scores["Cloud"] = team_scores.get("Cloud", 0) + 1
            elif "frontend" in finding.category.lower():
                team_scores["Frontend"] = team_scores.get("Frontend", 0) + 1
            elif "backend" in finding.category.lower():
                team_scores["Backend"] = team_scores.get("Backend", 0) + 1
            elif "api" in finding.category.lower():
                team_scores["API"] = team_scores.get("API", 0) + 1
            elif "database" in finding.category.lower():
                team_scores["Database"] = team_scores.get("Database", 0) + 1
            elif "devops" in finding.category.lower():
                team_scores["DevOps"] = team_scores.get("DevOps", 0) + 1
            else:
                team_scores["Security"] = team_scores.get("Security", 0) + 1
        
        if team_scores:
            return max(team_scores, key=team_scores.get)
        return None
    
    def _generate_correlated_title(self, findings: List[FindingNode]) -> str:
        """Generate title for correlated finding."""
        categories = set(f.category for f in findings)
        
        if len(categories) > 1:
            return f"Multi-Vector Security Issue: {len(findings)} related findings in {', '.join(categories)}"
        
        return f"Correlated: {findings[0].title} (and {len(findings)-1} related)"
    
    def _generate_correlated_description(
        self,
        findings: List[FindingNode],
        edges: List[FindingEdge],
    ) -> str:
        """Generate comprehensive description for correlated finding."""
        lines = [
            f"This finding represents {len(findings)} correlated security issues.",
            "",
            "Correlated Findings:",
        ]
        
        for finding in findings:
            lines.append(f"  • {finding.title} ({finding.severity.value}, confidence: {finding.confidence:.0%})")
        
        if edges:
            lines.append("")
            lines.append("Relationships:")
            for edge in edges[:3]:  # Show top 3
                source = next(f for f in findings if f.id == edge.source_id)
                target = next(f for f in findings if f.id == edge.target_id)
                lines.append(f"  • {source.title} {edge.correlation_type.value} {target.title}")
        
        return "\n".join(lines)
    
    def _generate_chain_description(self, findings: List[FindingNode]) -> str:
        """Generate description for attack chain."""
        stages = [f.attack_stage.value if f.attack_stage else "unknown" for f in findings]
        return f"Attack path: {' → '.join(stages)}"
    
    def _count_duplicates(self, findings: List[FindingNode]) -> int:
        """Count duplicate findings that were merged."""
        # Findings with identical titles are considered duplicates
        seen_titles: Dict[str, FindingNode] = {}
        duplicates = 0
        
        for finding in findings:
            normalized_title = finding.title.lower().strip()
            if normalized_title in seen_titles:
                duplicates += 1
            else:
                seen_titles[normalized_title] = finding
        
        return duplicates
    
    def add_rule(self, rule: CorrelationRule) -> None:
        """Add custom correlation rule."""
        self.rules.append(rule)
    
    def explain_correlation(
        self,
        source: FindingNode,
        target: FindingNode,
    ) -> Optional[str]:
        """Explain why two findings are correlated."""
        edge = self._correlation_cache.get((source.id, target.id))
        if edge:
            return edge.reasoning
        return None


@dataclass
class CorrelationResult:
    """Result of correlation operation."""
    correlated_findings: List[CorrelatedFinding]
    attack_chains: List[AttackChain]
    graph_edges: List[FindingEdge]
    duplicates_removed: int
    total_findings: int
    
    @property
    def reduction_percentage(self) -> float:
        """Percentage reduction in findings."""
        if self.total_findings == 0:
            return 0.0
        return (self.duplicates_removed / self.total_findings) * 100
    
    @property
    def final_finding_count(self) -> int:
        return len(self.correlated_findings)
