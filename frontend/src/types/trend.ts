/**
 * Trend Analysis Types for Hermes Sentinel
 */

// Time Series Data
export interface TrendDataPoint {
  timestamp: string;
  value: number;
  metadata?: Record<string, unknown>;
}

export interface TrendSeries {
  metric_name: string;
  data_points: TrendDataPoint[];
  analysis?: TrendAnalysis;
}

// Trend Analysis
export interface TrendAnalysis {
  direction: 'increasing' | 'decreasing' | 'stable' | 'volatile' | 'spiking' | 'plunging';
  slope: number;
  strength: number;
  confidence: number;
  avg_value: number;
  data_points?: number;
}

// Risk Velocity
export interface RiskVelocity {
  time_window_days: number;
  velocity_by_severity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  cumulative_velocity: number;
  trend_direction: string;
}

// MTTR Metrics
export interface MTTRMetrics {
  time_window_days: number;
  mean_resolution_hours: number | null;
  median_resolution_hours: number | null;
  p90_resolution_hours: number | null;
  p95_resolution_hours: number | null;
  total_resolved: number;
  resolution_trend: string;
  avg_days: number | null;
}

// Predictive Scoring
export interface PredictiveScore {
  metric_name: string;
  current_score: number;
  predicted_score_7d: number;
  predicted_score_30d: number;
  predicted_score_90d: number;
  confidence_interval: {
    lower: number;
    upper: number;
  };
  prediction_model: string;
}

// Comparative Analysis
export interface ComparativeChange {
  metric: string;
  current: number;
  previous: number;
  change: number;
  percentage_change: number;
  direction: 'increased' | 'decreased';
}

export interface ComparativeAnalysis {
  comparison_type: string;
  current_period: {
    start: string;
    end: string;
    metrics: Record<string, number>;
  };
  previous_period: {
    start: string;
    end: string;
    metrics: Record<string, number>;
  };
  absolute_changes: Record<string, number>;
  percentage_changes: Record<string, number>;
  significant_changes: ComparativeChange[];
}

// Anomalies
export interface TrendAnomaly {
  id: string;
  detected_at: string;
  metric_type: string;
  anomaly_type: 'spike' | 'dip' | 'outlier' | 'trend_break';
  expected_value: number;
  actual_value: number;
  deviation_percentage: number;
  is_acknowledged: boolean;
  acknowledged_at?: string;
  acknowledged_by?: string;
}

// Trend Summary
export interface TrendSummary {
  generated_at: string;
  risk_trends: Record<string, {
    metric_name: string;
    data_points: number;
    analysis: TrendAnalysis;
  }>;
  velocity: RiskVelocity | null;
  mttr: MTTRMetrics | null;
  predictive_scores: Record<string, PredictiveScore>;
  comparative_analysis: Record<string, ComparativeAnalysis>;
  anomalies: TrendAnomaly[];
}

// Chart Data
export interface ChartDataRequest {
  metric_types: string[];
  days: number;
  aggregation: 'raw' | 'hourly' | 'daily' | 'weekly' | 'monthly';
  scope_id?: string;
}

export interface ChartDataResponse {
  period: {
    start: string;
    end: string;
  };
  metrics: Record<string, TrendDataPoint[]>;
}

// Retention Policy
export interface RetentionPolicy {
  metric_type: string;
  raw_retention_days: number;
  hourly_retention_days: number;
  daily_retention_days: number;
  weekly_retention_days: number;
  monthly_retention_days: number | null;
  is_active: boolean;
}

// Metric Configuration
export interface MetricConfig {
  key: string;
  label: string;
  color: string;
  unit?: string;
  description: string;
  category: 'risk' | 'finding' | 'remediation' | 'velocity';
}

// Trend Filter Options
export interface TrendFilterOptions {
  registerId: string;
  days: number;
  granularity: 'raw' | 'hourly' | 'daily' | 'weekly';
  metricTypes: string[];
}
