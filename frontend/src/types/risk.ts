export interface RiskLevel {
  severity: string;
  score: number;
}

export interface Risk {
  id: string;
  title: string;
  description: string;
  severity: string;
  score: number;
  category: string;
  status: string;
  cvss_score: number | null;
  priority_score: number;
  remediation_effort: string;
  created_at: string;
}

export interface RiskRegister {
  id: string;
  name: string;
  description: string;
  total_risks: number;
  critical_count: number;
  high_count: number;
}

export interface RiskRegisterDetails {
  id: string;
  name: string;
  description: string;
  summary: {
    total_risks: number;
    open_risks: number;
    closed_risks: number;
    severity_distribution: Record<string, number>;
    category_distribution: Record<string, number>;
    average_risk_score: number;
    critical_risk_count: number;
    high_risk_count: number;
  };
}

export interface CVSSData {
  vector: string;
  base_score: number;
  severity: string;
  attack_vector: string;
  attack_complexity: string;
  privileges_required: string;
  user_interaction: string;
  scope: string;
  confidentiality_impact: string;
  integrity_impact: string;
  availability_impact: string;
}

export interface RiskHeatmap {
  matrix: (string[])[][];
  labels: {
    likelihood: string[];
    impact: string[];
  };
}

export interface PortfolioRisk {
  portfolio_risk_score: number;
  risk_level: string;
  total_open_risks: number;
  severity_distribution: Record<string, number>;
  critical_risk_count: number;
  high_risk_count: number;
  risk_velocity_30d: number;
}

export interface EnrichedVulnerability {
  cve_id: string;
  cvss: {
    baseScore: number;
    vectorString: string;
  } | null;
  epss: {
    epss_score: number;
    percentile: number;
  } | null;
  cvss_vector: CVSSData | null;
  enriched: boolean;
  exploit_likelihood: {
    score: number;
    level: string;
    cvss_component: number;
    epss_component: number | null;
  };
}

export interface CreateRiskRequest {
  title: string;
  description?: string;
  category?: string;
  cvss_vector?: string;
  asset_id?: string;
  likelihood?: number;
  business_impact?: number;
  remediation_effort?: string;
}

export interface CreateRegisterRequest {
  name: string;
  description?: string;
  assessment_id?: string;
}

export interface BulkEnrichRequest {
  cve_ids: string[];
}