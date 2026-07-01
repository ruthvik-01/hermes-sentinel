export type AssessmentStatus = 
  | 'created'
  | 'planning'
  | 'discovering'
  | 'scanning'
  | 'analyzing'
  | 'reporting'
  | 'completed'
  | 'failed'
  | 'cancelled'

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type Team =
  | 'frontend'
  | 'backend'
  | 'api'
  | 'database'
  | 'cloud'
  | 'devops'
  | 'security'
  | 'management'

export interface Assessment {
  id: string
  target: string
  name: string
  status: AssessmentStatus
  security_score: number
  findings_count: number
  critical_count?: number
  high_count?: number
  medium_count?: number
  low_count?: number
  progress: number
  current_tool?: string
  started_at?: string
  completed_at?: string
  created_at: string
}

export interface AssessmentTeam {
  team: Team
  status: 'waiting' | 'running' | 'completed' | 'failed'
  progress: number
  checks_completed: number
  checks_total: number
}

export interface TeamStatus {
  team: Team
  status: string
  progress: number
  checks_completed: number
  checks_total: number
}

export interface LiveScanData {
  assessment_id: string
  status: AssessmentStatus
  current_tool: string | null
  teams: TeamStatus[]
  checks_completed: number
  checks_total: number
  estimated_time_remaining: number | null
}

export interface Finding {
  id: string
  assessment_id: string
  title: string
  description: string
  severity: SeverityLevel
  confidence: number
  business_impact?: string
  affected_team: Team
  finding_type: string
  cwe_id?: string
  evidence: Evidence[]
  recommendation?: Recommendation
  tool_source?: string
  created_at: string
}

export interface Evidence {
  tool: string
  extracted_value?: string
  screenshot_path?: string
  timestamp: string
}

export interface Recommendation {
  description: string
  estimated_time: string
  difficulty: 'easy' | 'medium' | 'hard'
  code_example?: string
  references?: string[]
}

export interface CreateAssessmentRequest {
  target: string
  name?: string
  assessment_types: string[]
}

export interface DashboardStats {
  overall_score: number
  total_assessments: number
  critical_findings: number
  high_findings: number
  risk_trend: 'improving' | 'stable' | 'degrading'
  risk_change: number
}
