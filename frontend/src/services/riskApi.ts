import axios from 'axios';
import type { AxiosResponse } from 'axios';
import type {
  Risk,
  RiskRegister,
  RiskRegisterDetails,
  CVSSData,
  RiskHeatmap,
  PortfolioRisk,
  EnrichedVulnerability,
  CreateRiskRequest,
  CreateRegisterRequest,
} from '../types/risk';

const API_BASE_URL = 'http://localhost:8000';

const api = axios.create({
  baseURL: `${API_BASE_URL}/api/v1`,
  headers: {
    'Content-Type': 'application/json',
  },
});

export const riskApi = {
  // Risk Registers
  createRegister: (data: CreateRegisterRequest): Promise<RiskRegister> =>
    api.post('/risk/registers', null, { params: data }).then((r: AxiosResponse<RiskRegister>) => r.data),

  getRegister: (registerId: string): Promise<RiskRegisterDetails> =>
    api.get(`/risk/registers/${registerId}`).then((r: AxiosResponse<RiskRegisterDetails>) => r.data),

  // Risks
  createRisk: (registerId: string, data: CreateRiskRequest): Promise<Risk> =>
    api.post(`/risk/registers/${registerId}/risks`, data).then((r: AxiosResponse<Risk>) => r.data),

  listRisks: (registerId: string, params?: { severity?: string; status?: string; limit?: number }): Promise<Risk[]> =>
    api.get(`/risk/registers/${registerId}/risks`, { params }).then((r: AxiosResponse<Risk[]>) => r.data),

  getPriorityRisks: (registerId: string, limit: number = 10): Promise<Risk[]> =>
    api.get(`/risk/registers/${registerId}/risks/priority`, { params: { limit } }).then((r: AxiosResponse<Risk[]>) => r.data),

  getRisk: (riskId: string): Promise<Risk> =>
    api.get(`/risk/risks/${riskId}`).then((r: AxiosResponse<Risk>) => r.data),

  updateRiskStatus: (riskId: string, status: string): Promise<Risk> =>
    api.patch(`/risk/risks/${riskId}/status`, null, { params: { new_status: status } }).then((r: AxiosResponse<Risk>) => r.data),

  // CVSS
  calculateCVSS: (vector: string): Promise<CVSSData> =>
    api.post('/risk/cvss/calculate', { vector }).then((r: AxiosResponse<CVSSData>) => r.data),

  // Analytics
  getRiskHeatmap: (registerId: string): Promise<RiskHeatmap> =>
    api.get(`/risk/registers/${registerId}/heatmap`).then((r: AxiosResponse<RiskHeatmap>) => r.data),

  getPortfolioRisk: (registerId: string): Promise<PortfolioRisk> =>
    api.get(`/risk/registers/${registerId}/portfolio`).then((r: AxiosResponse<PortfolioRisk>) => r.data),

  // Intelligence
  enrichVulnerabilities: (cveIds: string[]): Promise<{ enriched: Record<string, EnrichedVulnerability>; count: number; timestamp: string }> =>
    api.post('/risk/intelligence/enrich', { cve_ids: cveIds }).then((r: AxiosResponse<{ enriched: Record<string, EnrichedVulnerability>; count: number; timestamp: string }>) => r.data),
};

export default api;