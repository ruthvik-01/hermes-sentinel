import axios, { AxiosInstance, AxiosResponse } from 'axios';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api/v1';

interface CloudSecurityStats {
  totalResources: number;
  compliantResources: number;
  nonCompliantResources: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
}

interface CloudProvider {
  id: string;
  name: string;
  status: 'connected' | 'disconnected' | 'error';
  lastScan: string;
  resourceCount: number;
}

interface SecurityFinding {
  id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'open' | 'in_progress' | 'resolved' | 'suppressed';
  provider: string;
  resourceType: string;
  resourceId: string;
  region: string;
  discoveredAt: string;
  updatedAt: string;
  remediation?: {
    description: string;
    steps: string[];
    automated: boolean;
    estimatedTime: string;
  };
  complianceFrameworks: string[];
  tags: Record<string, string>;
}

interface ComplianceCheck {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  provider: string;
  resourceTypes: string[];
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

interface ScanConfig {
  id: string;
  name: string;
  description: string;
  providers: string[];
  regions: string[];
  resourceTypes: string[];
  schedule: string;
  enabled: boolean;
  lastRun: string | null;
  nextRun: string | null;
}

class CloudApiService {
  private axiosInstance: AxiosInstance;

  constructor() {
    this.axiosInstance = axios.create({
      baseURL: `${API_BASE_URL}/cloud`,
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    // Request interceptor for authentication
    this.axiosInstance.interceptors.request.use(
      (config) => {
        const token = localStorage.getItem('authToken');
        if (token) {
          config.headers.Authorization = `Bearer ${token}`;
        }
        return config;
      },
      (error) => {
        return Promise.reject(error);
      }
    );

    // Response interceptor for error handling
    this.axiosInstance.interceptors.response.use(
      (response) => response,
      (error) => {
        if (error.response?.status === 401) {
          localStorage.removeItem('authToken');
          window.location.href = '/login';
        }
        return Promise.reject(error);
      }
    );
  }

  // Dashboard Stats
  async getSecurityStats(providerId?: string): Promise<CloudSecurityStats> {
    const params = providerId && providerId !== 'all' ? { provider: providerId } : {};
    const response: AxiosResponse<CloudSecurityStats> = await this.axiosInstance.get(
      '/stats',
      { params }
    );
    return response.data;
  }

  // Cloud Providers
  async getCloudProviders(): Promise<CloudProvider[]> {
    const response: AxiosResponse<CloudProvider[]> = await this.axiosInstance.get(
      '/providers'
    );
    return response.data;
  }

  async getCloudProvider(id: string): Promise<CloudProvider> {
    const response: AxiosResponse<CloudProvider> = await this.axiosInstance.get(
      `/providers/${id}`
    );
    return response.data;
  }

  async connectCloudProvider(provider: string, credentials: Record<string, string>): Promise<CloudProvider> {
    const response: AxiosResponse<CloudProvider> = await this.axiosInstance.post(
      '/providers',
      { provider, credentials }
    );
    return response.data;
  }

  async disconnectCloudProvider(id: string): Promise<void> {
    await this.axiosInstance.delete(`/providers/${id}`);
  }

  async testCloudProviderConnection(id: string): Promise<{ success: boolean; message: string }> {
    const response: AxiosResponse<{ success: boolean; message: string }> = await this.axiosInstance.post(
      `/providers/${id}/test`
    );
    return response.data;
  }

  // Security Findings
  async getRecentFindings(providerId?: string, limit: number = 50): Promise<SecurityFinding[]> {
    const params: any = { limit };
    if (providerId && providerId !== 'all') {
      params.provider = providerId;
    }
    const response: AxiosResponse<SecurityFinding[]> = await this.axiosInstance.get(
      '/findings',
      { params }
    );
    return response.data;
  }

  async getFindingById(id: string): Promise<SecurityFinding> {
    const response: AxiosResponse<SecurityFinding> = await this.axiosInstance.get(
      `/findings/${id}`
    );
    return response.data;
  }

  async updateFindingStatus(
    id: string,
    status: 'open' | 'in_progress' | 'resolved' | 'suppressed',
    comment?: string
  ): Promise<SecurityFinding> {
    const response: AxiosResponse<SecurityFinding> = await this.axiosInstance.patch(
      `/findings/${id}`,
      { status, comment }
    );
    return response.data;
  }

  async bulkUpdateFindingStatus(
    ids: string[],
    status: 'open' | 'in_progress' | 'resolved' | 'suppressed'
  ): Promise<{ updated: number }> {
    const response: AxiosResponse<{ updated: number }> = await this.axiosInstance.patch(
      '/findings/bulk',
      { ids, status }
    );
    return response.data;
  }

  // Compliance Checks
  async getComplianceChecks(provider?: string): Promise<ComplianceCheck[]> {
    const params = provider ? { provider } : {};
    const response: AxiosResponse<ComplianceCheck[]> = await this.axiosInstance.get(
      '/compliance-checks',
      { params }
    );
    return response.data;
  }

  async updateComplianceCheck(id: string, enabled: boolean): Promise<ComplianceCheck> {
    const response: AxiosResponse<ComplianceCheck> = await this.axiosInstance.patch(
      `/compliance-checks/${id}`,
      { enabled }
    );
    return response.data;
  }

  // Scanning
  async triggerScan(config?: Partial<ScanConfig>): Promise<{ scanId: string; status: string }> {
    const response: AxiosResponse<{ scanId: string; status: string }> = await this.axiosInstance.post(
      '/scans',
      config || {}
    );
    return response.data;
  }

  async getScanStatus(scanId: string): Promise<{
    scanId: string;
    status: 'pending' | 'running' | 'completed' | 'failed';
    progress: number;
    startedAt: string;
    completedAt: string | null;
    findingsCount: number;
  }> {
    const response: AxiosResponse<{
      scanId: string;
      status: 'pending' | 'running' | 'completed' | 'failed';
      progress: number;
      startedAt: string;
      completedAt: string | null;
      findingsCount: number;
    }> = await this.axiosInstance.get(`/scans/${scanId}`);
    return response.data;
  }

  async getScanConfigs(): Promise<ScanConfig[]> {
    const response: AxiosResponse<ScanConfig[]> = await this.axiosInstance.get(
      '/scan-configs'
    );
    return response.data;
  }

  async createScanConfig(config: Omit<ScanConfig, 'id'>): Promise<ScanConfig> {
    const response: AxiosResponse<ScanConfig> = await this.axiosInstance.post(
      '/scan-configs',
      config
    );
    return response.data;
  }

  // Reports
  async generateReport(
    type: 'pdf' | 'csv' | 'json',
    filters?: { provider?: string; severity?: string; status?: string }
  ): Promise<Blob> {
    const response: AxiosResponse<Blob> = await this.axiosInstance.get(
      '/reports',
      {
        params: { type, ...filters },
        responseType: 'blob'
      }
    );
    return response.data;
  }

  // Remediation
  async applyRemediation(findingId: string): Promise<{ success: boolean; message: string }> {
    const response: AxiosResponse<{ success: boolean; message: string }> = await this.axiosInstance.post(
      `/findings/${findingId}/remediate`
    );
    return response.data;
  }

  async previewRemediation(findingId: string): Promise<{
    actions: string[];
    estimatedTime: string;
    risk: 'low' | 'medium' | 'high';
  }> {
    const response: AxiosResponse<{
      actions: string[];
      estimatedTime: string;
      risk: 'low' | 'medium' | 'high';
    }> = await this.axiosInstance.get(`/findings/${findingId}/remediate/preview`);
    return response.data;
  }
}

export const cloudApi = new CloudApiService();
export default CloudApiService;
