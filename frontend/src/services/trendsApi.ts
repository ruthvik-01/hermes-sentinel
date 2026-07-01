/**
 * Trends API Client for Hermes Sentinel
 * 
 * Provides API methods for:
 * - Time-series data fetching
 * - Risk velocity metrics
 * - MTTR calculations
 * - Predictive scoring
 * - Comparative analysis
 * - Chart data transformation
 */

import type {
  TrendDataPoint,
  TrendAnalysis,
  RiskVelocity,
  MTTRMetrics,
  PredictiveScore,
  ComparativeAnalysis,
  TrendSummary,
  ChartDataRequest,
  ChartDataResponse,
  TrendFilterOptions,
} from '../types/trend';

const API_BASE = '/api/v1/trends';

/**
 * Fetch utility with error handling
 */
async function fetchWithError(url: string, options?: RequestInit): Promise<any> {
  const response = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
    },
    ...options,
  });

  if (!response.ok) {
    const error = await response.text();
    throw new Error(`API Error ${response.status}: ${error}`);
  }

  return response.json();
}

/**
 * Time-Series Data API
 */
export const trendsApi = {
  /**
   * Get historical trend data for a metric
   */
  async getHistoricalMetrics(
    metricType: string,
    registerId: string,
    options: {
      days?: number;
      granularity?: 'raw' | 'hourly' | 'daily' | 'weekly' | 'monthly';
    } = {}
  ): Promise<TrendDataPoint[]> {
    const { days = 30, granularity = 'daily' } = options;
    const params = new URLSearchParams({
      register_id: registerId,
      days: days.toString(),
      granularity,
    });

    return fetchWithError(`${API_BASE}/metrics/${metricType}?${params}`);
  },

  /**
   * Analyze trend direction and strength
   */
  async analyzeTrend(
    metricType: string,
    registerId: string,
    window: number = 7
  ): Promise<TrendAnalysis> {
    const params = new URLSearchParams({
      register_id: registerId,
      window: window.toString(),
    });

    return fetchWithError(`${API_BASE}/metrics/${metricType}/analysis?${params}`);
  },

  /**
   * Get multiple metrics at once
   */
  async getMultipleMetrics(
    metricTypes: string[],
    registerId: string,
    days: number = 30
  ): Promise<Record<string, TrendDataPoint[]>> {
    const results: Record<string, TrendDataPoint[]> = {};

    await Promise.all(
      metricTypes.map(async (metricType) => {
        results[metricType] = await this.getHistoricalMetrics(metricType, registerId, { days });
      })
    );

    return results;
  },
};

/**
 * Risk Velocity API
 */
export const velocityApi = {
  /**
   * Get risk velocity metrics
   */
  async getVelocity(
    registerId: string,
    windowDays: number = 30
  ): Promise<RiskVelocity> {
    return fetchWithError(`${API_BASE}/velocity/${registerId}?window_days=${windowDays}`);
  },

  /**
   * Get velocity trend over time
   */
  async getVelocityTrend(
    registerId: string,
    days: number = 30
  ): Promise<TrendDataPoint[]> {
    return fetchWithError(`${API_BASE}/velocity/${registerId}/trend?days=${days}`);
  },

  /**
   * Check if velocity is concerning
   */
  async checkVelocityAlerts(registerId: string): Promise<{
    hasAlert: boolean;
    alerts: Array<{
      severity: string;
      message: string;
      actual: number;
      threshold: number;
    }>;
  }> {
    const velocity = await this.getVelocity(registerId, 7);
    
    const alerts: Array<{
      severity: string;
      message: string;
      actual: number;
      threshold: number;
    }> = [];

    // Check critical threshold
    if (velocity.velocity_by_severity.critical > 0.1) {
      alerts.push({
        severity: 'critical',
        message: `Critical risk velocity (${velocity.velocity_by_severity.critical.toFixed(2)}/day) is concerning`,
        actual: velocity.velocity_by_severity.critical,
        threshold: 0.1,
      });
    }

    // Check high threshold
    if (velocity.velocity_by_severity.high > 0.5) {
      alerts.push({
        severity: 'high',
        message: `High risk velocity (${velocity.velocity_by_severity.high.toFixed(2)}/day) is elevated`,
        actual: velocity.velocity_by_severity.high,
        threshold: 0.5,
      });
    }

    // Check cumulative
    if (velocity.cumulative_velocity > 2.0) {
      alerts.push({
        severity: 'cumulative',
        message: `Overall risk velocity (${velocity.cumulative_velocity.toFixed(2)}) is high`,
        actual: velocity.cumulative_velocity,
        threshold: 2.0,
      });
    }

    return {
      hasAlert: alerts.length > 0,
      alerts,
    };
  },
};

/**
 * MTTR API
 */
export const mttrApi = {
  /**
   * Get MTTR metrics
   */
  async getMTTR(
    registerId: string,
    windowDays: number = 30
  ): Promise<MTTRMetrics> {
    return fetchWithError(`${API_BASE}/mttr/${registerId}?window_days=${windowDays}`);
  },

  /**
   * Get MTTR broken down by severity
   */
  async getMTTRBySeverity(
    registerId: string,
    windowDays: number = 30
  ): Promise<Record<string, MTTRMetrics>> {
    return fetchWithError(`${API_BASE}/mttr/${registerId}/by-severity?window_days=${windowDays}`);
  },

  /**
   * Get MTTR trend over time
   */
  async getMTTRTrend(
    registerId: string,
    periods: number = 4
  ): Promise<MTTRMetrics[]> {
    const params = new URLSearchParams({
      periods: periods.toString(),
    });
    return fetchWithError(`${API_BASE}/mttr/${registerId}/trend?${params}`);
  },

  /**
   * Check SLO compliance
   */
  checkSLOCompliance(
    mttr: MTTRMetrics,
    sloTargets: Record<string, number> = {
      critical: 24,    // 1 day
      high: 72,        // 3 days
      medium: 168,    // 7 days
      low: 336,       // 14 days
    }
  ): {
    compliant: boolean;
    violations: string[];
    complianceRate: number;
  } {
    const violations: string[] = [];
    let compliantCount = 0;
    let totalChecked = 0;

    for (const [severity, targetHours] of Object.entries(sloTargets)) {
      const actualHours = mttr.hours?.mean;
      if (actualHours !== null && actualHours !== undefined) {
        totalChecked++;
        if (actualHours <= targetHours) {
          compliantCount++;
        } else {
          violations.push(`${severity}: ${actualHours.toFixed(1)}h > ${targetHours}h target`);
        }
      }
    }

    return {
      compliant: violations.length === 0,
      violations,
      complianceRate: totalChecked > 0 ? (compliantCount / totalChecked) * 100 : 100,
    };
  },
};

/**
 * Predictive Scoring API
 */
export const predictiveApi = {
  /**
   * Get predictive scores for metrics
   */
  async getPredictiveScores(
    registerId: string,
    metrics: string[] = [
      'critical_risk_count',
      'high_risk_count',
      'average_risk_score'
    ]
  ): Promise<Record<string, PredictiveScore>> {
    const params = new URLSearchParams();
    metrics.forEach(m => params.append('metrics', m));

    return fetchWithError(`${API_BASE}/predictive/${registerId}?${params}`);
  },

  /**
   * Calculate new predictions with custom parameters
   */
  async calculatePredictions(
    registerId: string,
    request: ChartDataRequest
  ): Promise<Record<string, PredictiveScore>> {
    return fetchWithError(`${API_BASE}/predictive/${registerId}`, {
      method: 'POST',
      body: JSON.stringify(request),
    });
  },

  /**
   * Get trajectory for a metric
   */
  async getTrajectory(
    registerId: string,
    metricName: string,
    forecastDays: number = 90
  ): Promise<{
    forecast: Array<{
      date: string;
      value: number;
    }>;
    confidence: number;
    direction: string;
  }> {
    const scores = await this.getPredictiveScores(registerId, [metricName]);
    const score = scores[metricName];

    if (!score) {
      return { forecast: [], confidence: 0, direction: 'unknown' };
    }

    // Generate forecast points
    const forecast: Array<{ date: string; value: number }> = [];
    const now = new Date();

    for (let day = 1; day <= forecastDays; day += 7) {
      const date = new Date(now);
      date.setDate(date.getDate() + day);

      // Interpolate between predictions
      let value: number;
      if (day <= 7) {
        const ratio = day / 7;
        value = score.current_score + (score.predicted_score_7d - score.current_score) * ratio;
      } else if (day <= 30) {
        const ratio = (day - 7) / 23;
        value = score.predicted_score_7d + (score.predicted_score_30d - score.predicted_score_7d) * ratio;
      } else {
        const ratio = (day - 30) / 60;
        value = score.predicted_score_30d + (score.predicted_score_90d - score.predicted_score_30d) * ratio;
      }

      forecast.push({
        date: date.toISOString(),
        value: Math.max(0, Math.round(value * 100) / 100),
      });
    }

    return {
      forecast,
      confidence: score.trajectory === 'stable' ? 0.8 : 0.6,
      direction: score.trajectory,
    };
  },

  /**
   * Check if predicted change is significant
   */
  isSignificantChange(
    score: PredictiveScore,
    threshold: number = 10
  ): {
    isSignificant: boolean;
    direction: 'increasing' | 'decreasing' | 'stable';
    changePercent: number;
  } {
    const change7d = score.predicted_score_7d - score.current_score;
    const change30d = score.predicted_score_30d - score.current_score;
    const percentChange = score.current_score !== 0
      ? (change30d / score.current_score) * 100
      : 0;

    const isSignificant = Math.abs(percentChange) > threshold;
    const direction = percentChange > threshold
      ? 'increasing'
      : percentChange < -threshold
      ? 'decreasing'
      : 'stable';

    return {
      isSignificant,
      direction,
      changePercent: Math.round(percentChange * 100) / 100,
    };
  },
};

/**
 * Comparative Analysis API
 */
export const comparativeApi = {
  /**
   * Get period-over-period comparisons
   */
  async getComparisons(
    registerId: string,
    comparisonTypes: Array<'week_over_week' | 'month_over_month' | 'quarter_over_quarter'> = [
      'week_over_week',
      'month_over_month'
    ]
  ): Promise<Record<string, ComparativeAnalysis>> {
    const params = new URLSearchParams();
    comparisonTypes.forEach(t => params.append('comparison_types', t));

    return fetchWithError(`${API_BASE}/compare/${registerId}?${params}`);
  },

  /**
   * Get significant changes from comparison
   */
  getSignificantChanges(
    comparison: ComparativeAnalysis,
    threshold: number = 10
  ): Array<{
    metric: string;
    current: number;
    previous: number;
    change: number;
    percentChange: number;
    direction: 'increased' | 'decreased';
  }> {
    return comparison.significant_changes.filter(
      change => Math.abs(change.percentage_change) >= threshold
    );
  },
};

/**
 * Chart Data Transformation
 */
export const chartDataTransformer = {
  /**
   * Transform trend data for line charts
   */
  toLineChartData(
    dataPoints: TrendDataPoint[],
    options: {
      smoothing?: boolean;
      fillGaps?: boolean;
    } = {}
  ): Array<{
    x: string;
    y: number;
    label?: string;
  }> {
    const { smoothing = false, fillGaps = false } = options;

    if (!dataPoints.length) return [];

    // Sort by timestamp
    const sorted = [...dataPoints].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );

    let points = sorted.map(p => ({
      x: p.timestamp,
      y: p.value,
      label: new Date(p.timestamp).toLocaleDateString(),
    }));

    if (smoothing && points.length >= 3) {
      points = this.smoothData(points);
    }

    if (fillGaps && points.length >= 2) {
      points = this.fillMissingDates(points);
    }

    return points;
  },

  /**
   * Transform data for area charts with baseline
   */
  toAreaChartData(
    dataPoints: TrendDataPoint[],
    baseline: number = 0
  ): Array<{
    x: string;
    y: number;
    y0: number;
  }> {
    return dataPoints.map(p => ({
      x: p.timestamp,
      y: p.value,
      y0: baseline,
    }));
  },

  /**
   * Transform multiple series for multi-line chart
   */
  toMultiSeriesData(
    seriesMap: Record<string, TrendDataPoint[]>
  ): Array<{
    date: string;
  } & Record<string, number | null>> {
    const allDates = new Set<string>();
    const seriesByDate: Record<string, Record<string, number>> = {};

    Object.entries(seriesMap).forEach(([seriesName, points]) => {
      points.forEach(point => {
        const date = point.timestamp.split('T')[0];
        allDates.add(date);

        if (!seriesByDate[date]) {
          seriesByDate[date] = {};
        }
        seriesByDate[date][seriesName] = point.value;
      });
    });

    return Array.from(allDates)
      .sort()
      .map(date => ({
        date,
        ...seriesByDate[date] || {},
      }));
  },

  /**
   * Apply simple moving average smoothing
   */
  smoothData(
    points: Array<{ x: string; y: number }>,
    window: number = 3
  ): Array<{ x: string; y: number; label?: string }> {
    if (points.length < window) return points;

    const smoothed: Array<{ x: string; y: number; label?: string }> = [];

    for (let i = 0; i < points.length; i++) {
      const start = Math.max(0, i - Math.floor(window / 2));
      const end = Math.min(points.length, start + window);
      const slice = points.slice(start, end);
      const avg = slice.reduce((sum, p) => sum + p.y, 0) / slice.length;

      smoothed.push({
        x: points[i].x,
        y: Math.round(avg * 100) / 100,
        label: points[i].x,
      });
    }

    return smoothed;
  },

  /**
   * Fill missing dates in time series
   */
  fillMissingDates(
    points: Array<{ x: string; y: number }>
  ): Array<{ x: string; y: number; label?: string }> {
    if (points.length < 2) return points;

    const filled: Array<{ x: string; y: number; label?: string }> = [];
    const values = points.map(p => p.y);
    const avg = values.reduce((a, b) => a + b, 0) / values.length;

    for (let i = 0; i < points.length - 1; i++) {
      filled.push(points[i]);

      const currDate = new Date(points[i].x);
      const nextDate = new Date(points[i + 1].x);
      const diffDays = Math.floor(
        (nextDate.getTime() - currDate.getTime()) / (1000 * 60 * 60 * 24)
      );

      // Fill gaps with interpolated values
      if (diffDays > 1) {
        const step = (points[i + 1].y - points[i].y) / diffDays;
        for (let d = 1; d < diffDays; d++) {
          const fillDate = new Date(currDate);
          fillDate.setDate(fillDate.getDate() + d);
          filled.push({
            x: fillDate.toISOString(),
            y: Math.round((points[i].y + step * d) * 100) / 100,
            label: fillDate.toLocaleDateString(),
          });
        }
      }
    }

    filled.push(points[points.length - 1]);
    return filled;
  },

  /**
   * Transform data for trend indicator (up/down arrow)
   */
  toTrendIndicator(
    current: number,
    previous: number
  ): {
    direction: 'up' | 'down' | 'flat';
    change: number;
    percent: number;
    isSignificant: boolean;
  } {
    const change = current - previous;
    const percent = previous !== 0 ? (change / previous) * 100 : 0;
    const isSignificant = Math.abs(percent) > 5;

    return {
      direction: change > 0.01 ? 'up' : change < -0.01 ? 'down' : 'flat',
      change: Math.round(change * 100) / 100,
      percent: Math.round(percent * 100) / 100,
      isSignificant,
    };
  },

  /**
   * Generate chart color based on trend direction
   */
  getTrendColor(
    direction: 'increasing' | 'decreasing' | 'stable' | 'volatile',
    isPositive: boolean = false
  ): string {
    const colors = {
      increasing: isPositive ? '#22c55e' : '#ef4444', // green for good, red for bad
      decreasing: isPositive ? '#ef4444' : '#22c55e',
      stable: '#3b82f6', // blue
      volatile: '#f59e0b', // amber
    };

    return colors[direction] || colors.stable;
  },
};

/**
 * Trend Summary API
 */
export const trendSummaryApi = {
  /**
   * Get comprehensive trend summary
   */
  async getSummary(
    registerId: string,
    days: number = 30
  ): Promise<TrendSummary> {
    return fetchWithError(`${API_BASE}/summary/${registerId}?days=${days}`);
  },

  /**
   * Filter trend data
   */
  async filterTrends(
    registerId: string,
    filters: TrendFilterOptions
  ): Promise<ChartDataResponse> {
    return fetchWithError(`${API_BASE}/summary/${registerId}/filter`, {
      method: 'POST',
      body: JSON.stringify(filters),
    });
  },
};

// Default export for convenience
export default {
  trends: trendsApi,
  velocity: velocityApi,
  mttr: mttrApi,
  predictive: predictiveApi,
  comparative: comparativeApi,
  summary: trendSummaryApi,
  chart: chartDataTransformer,
};
