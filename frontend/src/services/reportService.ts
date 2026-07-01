import axios from 'axios';
import type {
  ReportGenerationRequest,
  ReportGenerationResponse,
  ReportTemplate,
  ReportListItem,
  ExecutiveSummary,
} from '../types/report';

interface RiskRegisterExportRequest {
  format: 'pdf' | 'html' | 'docx' | 'markdown' | 'json';
  include_mitigated: boolean;
  include_closed: boolean;
  group_by?: string;
}

const API_BASE_URL = import.meta.env?.VITE_API_URL || 'http://localhost:8000';

const apiClient = axios.create({
  baseURL: `${API_BASE_URL}/api/v1/reports`,
  headers: {
    'Content-Type': 'application/json',
  },
});

export const ReportService = {
  /**
   * Generate a report for an assessment
   */
  async generateReport(
    assessmentId: string,
    request: ReportGenerationRequest
  ): Promise<ReportGenerationResponse> {
    const response = await apiClient.post<ReportGenerationResponse>(
      `/assessments/${assessmentId}/generate`,
      request
    );
    return response.data;
  },

  /**
   * Generate an executive summary
   */
  async generateExecutiveSummary(
    assessmentId: string,
    includeAI: boolean = false
  ): Promise<ExecutiveSummary> {
    const response = await apiClient.post<ExecutiveSummary>(
      `/assessments/${assessmentId}/executive-summary`,
      null,
      {
        params: { include_ai: includeAI },
      }
    );
    return response.data;
  },

  /**
   * Export risk register
   */
  async exportRiskRegister(
    assessmentId: string,
    request: RiskRegisterExportRequest
  ): Promise<Blob> {
    const response = await apiClient.post<Blob>(
      `/assessments/${assessmentId}/risk-register`,
      request,
      {
        responseType: 'blob',
      }
    );
    return response.data;
  },

  /**
   * Download a generated report
   */
  async downloadReport(reportId: string): Promise<Blob> {
    const response = await apiClient.get<Blob>(`/${reportId}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Get download URL for a report
   */
  getDownloadUrl(reportId: string): string {
    return `${API_BASE_URL}/api/v1/reports/${reportId}/download`;
  },

  /**
   * List all reports for an assessment
   */
  async listAssessmentReports(
    assessmentId: string,
    skip: number = 0,
    limit: number = 100
  ): Promise<ReportListItem[]> {
    const response = await apiClient.get<ReportListItem[]>(
      `/assessments/${assessmentId}/list`,
      {
        params: { skip, limit },
      }
    );
    return response.data;
  },

  /**
   * List available report templates
   */
  async listTemplates(reportType?: string): Promise<ReportTemplate[]> {
    const params = reportType ? { report_type: reportType } : {};
    const response = await apiClient.get<ReportTemplate[]>('/templates', {
      params,
    });
    return response.data;
  },

  /**
   * Preview a report
   */
  async previewReport(
    assessmentId: string,
    request: ReportGenerationRequest
  ): Promise<string> {
    const response = await apiClient.post<string>(
      `/assessments/${assessmentId}/preview`,
      request,
      {
        responseType: 'text',
      }
    );
    return response.data;
  },

  /**
   * Validate and upload a logo
   */
  async validateLogo(file: File): Promise<{
    valid: boolean;
    logo_data: string;
    logo_format: string;
    size_bytes: number;
  }> {
    const formData = new FormData();
    formData.append('file', file);

    const response = await apiClient.post('/branding/validate-logo', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return response.data;
  },

  /**
   * Delete a report
   */
  async deleteReport(reportId: string): Promise<void> {
    await apiClient.delete(`/${reportId}`);
  },

  /**
   * Get default sections for a report type
   */
  getDefaultSections(reportType: string): ReportSection[] {
    const defaults: Record<string, { default_sections: ReportSection[] }> = {
      executive: {
        default_sections: [
          {
            section_type: 'executive_summary',
            title: 'Executive Summary',
            enabled: true,
            order: 1,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'risk_overview',
            title: 'Risk Overview',
            enabled: true,
            order: 2,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'key_findings',
            title: 'Key Findings',
            enabled: true,
            order: 3,
            include_evidence: true,
            include_screenshots: true,
            max_items: 10,
          },
          {
            section_type: 'recommendations',
            title: 'Strategic Recommendations',
            enabled: true,
            order: 4,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'next_steps',
            title: 'Next Steps',
            enabled: true,
            order: 5,
            include_evidence: false,
            include_screenshots: false,
          },
        ],
      },
      technical: {
        default_sections: [
          {
            section_type: 'executive_summary',
            title: 'Executive Summary',
            enabled: true,
            order: 1,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'methodology',
            title: 'Methodology',
            enabled: true,
            order: 2,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'findings',
            title: 'Detailed Findings',
            enabled: true,
            order: 3,
            include_evidence: true,
            include_screenshots: true,
          },
          {
            section_type: 'risks',
            title: 'Risk Analysis',
            enabled: true,
            order: 4,
            include_evidence: false,
            include_screenshots: false,
          },
          {
            section_type: 'evidence',
            title: 'Evidence Documentation',
            enabled: true,
            order: 5,
            include_evidence: true,
            include_screenshots: true,
          },
          {
            section_type: 'recommendations',
            title: 'Remediation Recommendations',
            enabled: true,
            order: 6,
            include_evidence: false,
            include_screenshots: false,
          },
        ],
      },
    };

    return defaults[reportType]?.default_sections || [];
  },
};
