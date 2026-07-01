import axios, { AxiosInstance, AxiosResponse } from 'axios';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api/v1';

interface TrendDataPoint {
  timestamp: string;
  value: number;
  metric: string;
  tags?: Record<string, string>;
}

interface SecurityTrend {
  period: string;
  totalFindings: number;
  newFindings: number;
  resolvedFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
}

interface ComplianceTrend {
  period: string;
  overallScore: number;
  compliantControls: number;
  nonCompliantControls: number;
  partialControls: number;
  notApplicableControls: number;
}

interface RiskTrend {
  period: string;
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  riskFactors: {
    name: string;
    weight: number;
    score: number;
    trend: 'increasing' | 'decreasing' | 'stable';
  }[];
}

interface AssetTrend {
  period: string;
  totalAssets: number;
  newAssets: number;
  removedAssets: number;
  byType: Record<string, number>;
  byCloudProvider: Record<string, number>;
}

interface IncidentTrend {
  period: string;
  totalIncidents: number;
  openIncidents: number;
  resolvedIncidents: number;
  meanTimeToResolution: number;
  bySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

interface DashboardTrends {
  timeRange: string;
  securityTrends: SecurityTrend[];
  complianceTrends: ComplianceTrend[];
  riskTrends: RiskTrend[];
  assetTrends: AssetTrend[];
  incidentTrends: IncidentTrend[];
}

interface AlertTrend {
  timestamp: string;
  totalAlerts: number;
  triggered: number;
  acknowledged: number;
  resolved: number;
  falsePositives: number;
}

interface VulnerabilityTrend {
  period: string;
  totalVulnerabilities: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  patchedCount: number;
  unpatchedCount: number;
  byCategory: Record<string, number>;
}

class TrendsApiService {
  private axiosInstance: AxiosInstance;

  constructor() {
    this.axiosInstance = axios.create({
      baseURL: `${API_BASE_URL}/trends`,
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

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

  // Security Trends
  async getSecurityTrends(
    startDate: string,
    endDate: string,
    granularity: 'hourly' | 'daily' | 'weekly' | 'monthly' = 'daily'
  ): Promise<SecurityTrend[]> {
    const response: AxiosResponse<SecurityTrend[]> = await this.axiosInstance.get(
      '/security',
      {
        params: { startDate, endDate, granularity }
      }
    );
    return response.data;
  }

  async getFindingTrends(
    startDate: string,
    endDate: string,
    severity?: string
  ): Promise<TrendDataPoint[]> {
    const response: AxiosResponse<TrendDataPoint[]> = await this.axiosInstance.get(
      '/security/findings',
      {
        params: { startDate, endDate, severity }
      }
    );
    return response.data;
  }

  // Compliance Trends
  async getComplianceTrends(
    startDate: string,
    endDate: string,
    frameworkId?: string
  ): Promise<ComplianceTrend[]> {
    const params: any = { startDate, endDate };
    if (frameworkId) {
      params.framework = frameworkId;
    }
    const response: AxiosResponse<ComplianceTrend[]> = await this.axiosInstance.get(
      '/compliance',
      { params }
    );
    return response.data;
  }

  async getFrameworkTrends(frameworkId: string): Promise<ComplianceTrend[]> {
    const response: AxiosResponse<ComplianceTrend[]> = await this.axiosInstance.get(
      `/compliance/frameworks/${frameworkId}`
    );
    return response.data;
  }

  async getControlTrend(controlId: string): Promise<ComplianceTrend[]> {
    const response: AxiosResponse<ComplianceTrend[]> = await this.axiosInstance.get(
      `/compliance/controls/${controlId}`
    );
    return response.data;
  }

  // Risk Trends
  async getRiskTrends(
    startDate: string,
    endDate: string
  ): Promise<RiskTrend[]> {
    const response: AxiosResponse<RiskTrend[]> = await this.axiosInstance.get(
      '/risk',
      {
        params: { startDate, endDate }
      }
    );
    return response.data;
  }

  async getRiskFactors(): Promise<{
    name: string;
    description: string;
    weight: number;
    currentScore: number;
    trend: 'increasing' | 'decreasing' | 'stable';
  }[]> {
    const response: AxiosResponse<{
      name: string;
      description: string;
      weight: number;
      currentScore: number;
      trend: 'increasing' | 'decreasing' | 'stable';
    }[]> = await this.axiosInstance.get('/risk/factors');
    return response.data;
  }

  // Asset Trends
  async getAssetTrends(
    startDate: string,
    endDate: string,
    assetType?: string
  ): Promise<AssetTrend[]> {
    const params: any = { startDate, endDate };
    if (assetType) {
      params.assetType = assetType;
    }
    const response: AxiosResponse<AssetTrend[]> = await this.axiosInstance.get(
      '/assets',
      { params }
    );
    return response.data;
  }

  async getAssetGrowthRate(days: number = 30): Promise<{
    growthRate: number;
    trend: 'increasing' | 'decreasing' | 'stable';
    change: number;
  }> {
    const response: AxiosResponse<{
      growthRate: number;
      trend: 'increasing' | 'decreasing' | 'stable';
      change: number;
    }> = await this.axiosInstance.get('/assets/growth', {
      params: { days }
    });
    return response.data;
  }

  // Incident Trends
  async getIncidentTrends(
    startDate: string,
    endDate: string
  ): Promise<IncidentTrend[]> {
    const response: AxiosResponse<IncidentTrend[]> = await this.axiosInstance.get(
      '/incidents',
      {
        params: { startDate, endDate }
      }
    );
    return response.data;
  }

  async getMeanTimeToResolution(days: number = 90): Promise<{
    mttr: number;
    bySeverity: Record<string, number>;
    trend: number;
  }> {
    const response: AxiosResponse<{
      mttr: number;
      bySeverity: Record<string, number>;
      trend: number;
    }> = await this.axiosInstance.get('/incidents/mttr', {
      params: { days }
    });
    return response.data;
  }

  // Vulnerability Trends
  async getVulnerabilityTrends(
    startDate: string,
    endDate: string,
    severity?: string
  ): Promise<VulnerabilityTrend[]> {
    const params: any = { startDate, endDate };
    if (severity) {
      params.severity = severity;
    }
    const response: AxiosResponse<VulnerabilityTrend[]> = await this.axiosInstance.get(
      '/vulnerabilities',
      { params }
    );
    return response.data;
  }

  async getPatchingMetrics(days: number = 30): Promise<{
    patchRate: number;
    criticalPatchRate: number;
    avgDaysToPatch: number;
    unpatchedCount: number;
  }> {
    const response: AxiosResponse<{
      patchRate: number;
      criticalPatchRate: number;
      avgDaysToPatch: number;
      unpatchedCount: number;
    }> = await this.axiosInstance.get('/vulnerabilities/patching', {
      params: { days }
    });
    return response.data;
  }

  // Alert Trends
  async getAlertTrends(
    startDate: string,
    endDate: string
  ): Promise<AlertTrend[]> {
    const response: AxiosResponse<AlertTrend[]> = await this.axiosInstance.get(
      '/alerts',
      {
        params: { startDate, endDate }
      }
    );
    return response.data;
  }

  async getAlertMetrics(days: number = 7): Promise<{
    totalAlerts: number;
    acknowledgedRate: number;
    resolvedRate: number;
    falsePositiveRate: number;
    avgResponseTime: number;
  }> {
    const response: AxiosResponse<{
      totalAlerts: number;
      acknowledgedRate: number;
      resolvedRate: number;
      falsePositiveRate: number;
      avgResponseTime: number;
    }> = await this.axiosInstance.get('/alerts/metrics', {
      params: { days }
    });
    return response.data;
  }

  // Dashboard Summary
  async getDashboardTrends(
    timeRange: '1d' | '7d' | '30d' | '90d' | '1y' = '30d'
  ): Promise<DashboardTrends> {
    const response: AxiosResponse<DashboardTrends> = await this.axiosInstance.get(
      '/dashboard',
      {
        params: { timeRange }
      }
    );
    return response.data;
  }

  // Comparison APIs
  async comparePeriods(
    period1Start: string,
    period1End: string,
    period2Start: string,
    period2End: string,
    metric: string
  ): Promise<{
    period1: number;
    period2: number;
    change: number;
    changePercent: number;
    trend: 'increasing' | 'decreasing' | 'stable';
  }> {
    const response: AxiosResponse<{
      period1: number;
      period2: number;
      change: number;
      changePercent: number;
      trend: 'increasing' | 'decreasing' | 'stable';
    }> = await this.axiosInstance.get('/compare', {
      params: {
        period1Start,
        period1End,
        period2Start,
        period2End,
        metric
      }
    });
    return response.data;
  }

  async getAnomalies(
    startDate: string,
    endDate: string,
    threshold: number = 2
  ): Promise<{
    timestamp: string;
    metric: string;
    expectedValue: number;
    actualValue: number;
    deviation: number;
    severity: 'low' | 'medium' | 'high';
  }[]> {
    const response: AxiosResponse<{
      timestamp: string;
      metric: string;
      expectedValue: number;
      actualValue: number;
      deviation: number;
      severity: 'low' | 'medium' | 'high';
    }[]> = await this.axiosInstance.get('/anomalies', {
      params: { startDate, endDate, threshold }
    });
    return response.data;
  }

  // Export
  async exportTrends(
    type: 'csv' | 'json' | 'pdf',
    startDate: string,
    endDate: string,
    metrics: string[]
  ): Promise<Blob> {
    const response: AxiosResponse<Blob> = await this.axiosInstance.get(
      '/export',
      {
        params: { type, startDate, endDate, metrics },
        responseType: 'blob'
      }
    );
    return response.data;
  }
}

export const trendsApi = new TrendsApiService();
export default TrendsApiService;
