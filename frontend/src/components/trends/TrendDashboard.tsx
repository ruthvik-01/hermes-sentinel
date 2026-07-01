import { useState, useEffect } from 'react';
import type { 
  TrendDataPoint, 
  TrendAnalysis,
  TrendFilterOptions 
} from '../../types/trend';
import { TrendChart } from './TrendChart';
import styles from './TrendDashboard.module.css';

interface MetricData {
  data: TrendDataPoint[];
  analysis: TrendAnalysis;
}

interface TrendDashboardProps {
  registerId?: string;
  defaultDays?: number;
}

export function TrendDashboard({ 
  registerId = 'default', 
  defaultDays = 30 
}: TrendDashboardProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [metrics, setMetrics] = useState<Record<string, MetricData>>({});
  const [filters, setFilters] = useState<TrendFilterOptions>({
    registerId,
    days: defaultDays,
    granularity: 'daily',
    metricTypes: ['critical_risk_count', 'high_risk_count', 'average_risk_score', 'total_risks']
  });
  const [selectedMetrics, setSelectedMetrics] = useState<string[]>(
    ['critical_risk_count', 'high_risk_count', 'average_risk_score']
  );

  // Mock data generation
  useEffect(() => {
    const generateMockData = () => {
      const mockMetrics: Record<string, MetricData> = {};
      
      const metricConfigs: Record<string, { base: number; volatility: number }> = {
        critical_risk_count: { base: 2, volatility: 0.5 },
        high_risk_count: { base: 5, volatility: 1 },
        average_risk_score: { base: 6.5, volatility: 0.3 },
        total_risks: { base: 25, volatility: 2 },
      };
      
      Object.entries(metricConfigs).forEach(([key, config]) => {
        const data: TrendDataPoint[] = [];
        const now = new Date();
        
        for (let i = filters.days; i >= 0; i--) {
          const date = new Date(now);
          date.setDate(date.getDate() - i);
          
          // Generate value with some realistic variation
          const trend = Math.sin(i / 7) * config.volatility * 0.5;
          const noise = (Math.random() - 0.5) * config.volatility;
          const value = Math.max(0, config.base + trend + noise);
          
          data.push({
            timestamp: date.toISOString(),
            value: Number(value.toFixed(2)),
            metadata: { dayOfWeek: date.getDay() }
          });
        }
        
        // Calculate analysis
        const values = data.map(d => d.value);
        const firstValues = values.slice(0, Math.floor(values.length / 2));
        const lastValues = values.slice(Math.floor(values.length / 2));
        
        const firstAvg = firstValues.reduce((a, b) => a + b, 0) / firstValues.length;
        const lastAvg = lastValues.reduce((a, b) => a + b, 0) / lastValues.length;
        
        let direction: TrendAnalysis['direction'] = 'stable';
        const change = ((lastAvg - firstAvg) / firstAvg) * 100;
        
        if (Math.abs(change) < 5) direction = 'stable';
        else if (change > 15) direction = 'spiking';
        else if (change > 5) direction = 'increasing';
        else if (change < -15) direction = 'plunging';
        else if (change < -5) direction = 'decreasing';
        
        const volatility = Math.max(...values) - Math.min(...values);
        if (volatility > config.base * 0.3) direction = 'volatile';
        
        mockMetrics[key] = {
          data,
          analysis: {
            direction,
            slope: (lastAvg - firstAvg) / filters.days,
            strength: Math.abs(change) / 100,
            confidence: 0.8 + Math.random() * 0.15,
            avg_value: values.reduce((a, b) => a + b, 0) / values.length,
            data_points: data.length
          }
        };
      });
      
      setMetrics(mockMetrics);
      setLoading(false);
    };

    generateMockData();
  }, [filters.days, filters.registerId]);

  const handleDaysChange = (days: number) => {
    setFilters(prev => ({ ...prev, days }));
  };

  const handleMetricToggle = (metric: string) => {
    setSelectedMetrics(prev => 
      prev.includes(metric) 
        ? prev.filter(m => m !== metric)
        : [...prev, metric]
    );
  };

  const getMetricLabel = (key: string): string => {
    const labels: Record<string, string> = {
      critical_risk_count: 'Critical Risks',
      high_risk_count: 'High Risks',
      average_risk_score: 'Avg Risk Score',
      total_risks: 'Total Risks',
      open_risks: 'Open Risks'
    };
    return labels[key] || key.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
  };

  const getMetricColor = (key: string): string => {
    const colors: Record<string, string> = {
      critical_risk_count: '#ef4444',
      high_risk_count: '#f97316',
      average_risk_score: '#3b82f6',
      total_risks: '#10b981',
      open_risks: '#8b5cf6'
    };
    return colors[key] || '#64748b';
  };

  if (loading) {
    return (
      <div className={styles.loading}>
        <div className={styles.spinner} />
        <p>Loading trend analysis...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className={styles.error}>
        <p>{error}</p>
        <button onClick={() => window.location.reload()}>Retry</button>
      </div>
    );
  }

  return (
    <div className={styles.dashboard}>
      {/* Header */}
      <div className={styles.header}>
        <div>
          <h1 className={styles.title}>Risk Trend Analysis</h1>
          <p className={styles.subtitle}>Historical trends and predictive insights</p>
        </div>
        
        {/* Filters */}
        <div className={styles.filters}>
          <div className={styles.filterGroup}>
            <label className={styles.filterLabel}>Time Range</label>
            <select 
              className={styles.filterSelect}
              value={filters.days}
              onChange={(e) => handleDaysChange(Number(e.target.value))}
            >
              <option value={7}>Last 7 Days</option>
              <option value={14}>Last 14 Days</option>
              <option value={30}>Last 30 Days</option>
              <option value={60}>Last 60 Days</option>
              <option value={90}>Last 90 Days</option>
            </select>
          </div>
          
          <div className={styles.filterGroup}>
            <label className={styles.filterLabel}>Granularity</label>
            <select 
              className={styles.filterSelect}
              value={filters.granularity}
              onChange={(e) => setFilters(prev => ({ 
                ...prev, 
                granularity: e.target.value as TrendFilterOptions['granularity'] 
              }))}
            >
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </div>
        </div>
      </div>

      {/* Metric Selector */}
      <div className={styles.metricSelector}>
        <span className={styles.metricLabel}>Metrics:</span>
        {Object.keys(metrics).map(key => (
          <button
            key={key}
            className={`${styles.metricChip} ${
              selectedMetrics.includes(key) ? styles.metricChipActive : ''
            }`}
            onClick={() => handleMetricToggle(key)}
            style={{
              '--metric-color': getMetricColor(key)
            } as React.CSSProperties}
          >
            <span 
              className={styles.metricChipDot}
              style={{ backgroundColor: getMetricColor(key) }}
            />
            {getMetricLabel(key)}
          </button>
        ))}
      </div>

      {/* Trend Charts Grid */}
      <div className={styles.chartsGrid}>
        {selectedMetrics
          .filter(key => metrics[key])
          .map(key => (
            <div key={key} className={styles.chartCard}>
              <TrendChart
                data={metrics[key].data}
                title={getMetricLabel(key)}
                color={getMetricColor(key)}
                height={200}
                showGrid={true}
                analysis={metrics[key].analysis}
              />
            </div>
          ))}
      </div>

      {/* Summary Stats */}
      <div className={styles.summarySection}>
        <h3 className={styles.sectionTitle}>Trend Summary</h3>
        <div className={styles.summaryGrid}>
          {selectedMetrics.map(key => {
            if (!metrics[key]) return null;
            const { analysis } = metrics[key];
            return (
              <div key={key} className={styles.summaryCard}>
                <div 
                  className={styles.summaryIndicator}
                  style={{ backgroundColor: getMetricColor(key) }}
                />
                <div className={styles.summaryContent}>
                  <span className={styles.summaryName}>{getMetricLabel(key)}</span>
                  <div className={styles.summaryStats}>
                    <span className={styles.summaryValue}>
                      {analysis.avg_value.toFixed(2)}
                    </span>
                    <span 
                      className={`${styles.summaryTrend} ${
                        analysis.direction === 'increasing' || analysis.direction === 'spiking' 
                          ? styles.trendUp 
                          : analysis.direction === 'decreasing' || analysis.direction === 'plunging'
                          ? styles.trendDown
                          : ''
                      }`}
                    >
                      {analysis.direction === 'increasing' || analysis.direction === 'spiking' ? '↑'
                        : analysis.direction === 'decreasing' || analysis.direction === 'plunging' ? '↓'
                        : '→'} {analysis.direction}
                    </span>
                  </div>
                  <span className={styles.summaryConfidence}>
                    Confidence: {(analysis.confidence * 100).toFixed(0)}%
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
