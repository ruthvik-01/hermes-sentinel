/**
 * Report Generator Types
 */

export type ReportType = 'executive' | 'technical' | 'compliance' | 'risk_register' | 'findings_detail' | 'full_assessment';
export type ReportFormat = 'pdf' | 'html' | 'docx' | 'markdown' | 'json';
export type ClassificationLevel = 'public' | 'internal' | 'confidential' | 'secret';

export interface ReportSection {
  section_type: string;
  title: string;
  enabled: boolean;
  order: number;
  include_evidence: boolean;
  include_screenshots: boolean;
  custom_content?: string;
  max_items?: number;
}

export interface BrandingConfig {
  company_name: string;
  primary_color: string;
  secondary_color: string;
  accent_color: string;
  header_text?: string;
  footer_text: string;
  disclaimer: string;
  logo_data?: string;
}

export interface ReportGenerationRequest {
  report_type: ReportType;
  format: ReportFormat;
  title?: string;
  subtitle?: string;
  include_evidence: boolean;
  include_screenshots: boolean;
  do_score_obfuscation: boolean;
  classification_level: ClassificationLevel;
  language: string;
  branding?: BrandingConfig;
  sections?: ReportSection[];
}

export interface ReportGenerationResponse {
  report_id: string;
  report_type: ReportType;
  format: ReportFormat;
  title: string;
  file_size_bytes: number;
  created_at: string;
  download_url: string;
}

export interface ReportTemplate {
  id: string;
  name: string;
  description: string;
  report_type: ReportType;
  default_sections: ReportSection[];
  preview_image_url?: string;
}

export interface ReportListItem {
  id: string;
  assessment_id: string;
  report_type: ReportType;
  format: ReportFormat;
  title: string;
  file_size_bytes: number;
  created_at: string;
  created_by: string;
}

export interface ExecutiveSummary {
  assessment_id: string;
  generated_at: string;
  overall_risk: string;
  risk_description: string;
  security_score: number;
  findings_summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  key_takeaways: string[];
  ai_insights?: {
    available: boolean;
    executive_summary?: string;
  };
}

export interface ReportBuilderState {
  selectedTemplate: ReportTemplate | null;
  config: Partial<ReportGenerationRequest>;
  preview: string | null;
  isLoading: boolean;
  step: 'template' | 'configure' | 'preview' | 'generate';
}
