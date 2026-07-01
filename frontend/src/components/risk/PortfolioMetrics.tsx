import type { PortfolioRisk } from '../../types/risk';
import styles from './PortfolioMetrics.module.css';

interface PortfolioMetricsProps {
  portfolio: PortfolioRisk;
}

export function PortfolioMetrics({ portfolio }: PortfolioMetricsProps) {
  const getRiskLevelColor = (level: string) => {
    switch (level) {
      case 'critical': return '#ef4444';
      case 'high': return '#f97316';
      case 'medium': return '#eab308';
      default: return '#22c55e';
    }
  };

  const getTrendIndicator = (velocity: number) => {
    if (velocity > 5) return { icon: '↗️', label: 'Rising' };
    if (velocity > 0) return { icon: '→', label: 'Stable' };
    return { icon: '↘️', label: 'Improving' };
  };

  const trend = getTrendIndicator(portfolio.risk_velocity_30d);

  return (
    <div className={styles.container}>
      <h3 className={styles.title}>Portfolio Risk Metrics</h3>
      
      <div className={styles.metricsGrid}>
        {/* Overall Risk Score */}
        <div className={styles.metric}>
          <div 
            className={styles.scoreCircle}
            style={{ 
              borderColor: getRiskLevelColor(portfolio.risk_level),
              color: getRiskLevelColor(portfolio.risk_level)
            }}
          >
            <span className={styles.scoreValue}>{portfolio.portfolio_risk_score.toFixed(1)}</span>
            <span className={styles.scoreLabel}>Risk Score</span>
          </div>
        </div>

        {/* Risk Level Badge */}
        <div className={styles.metric}>
          <div className={styles.label}>Risk Level</div>
          <div 
            className={styles.badge}
            style={{ backgroundColor: getRiskLevelColor(portfolio.risk_level) }}
          >
            {portfolio.risk_level.toUpperCase()}
          </div>
        </div>

        {/* Open Risks */}
        <div className={styles.metric}>
          <div className={styles.label}>Open Risks</div>
          <div className={styles.value}>{portfolio.total_open_risks}</div>
        </div>

        {/* Critical Count */}
        <div className={styles.metric}>
          <div className={styles.label}>Critical</div>
          <div className={styles.value} style={{ color: '#ef4444' }}>
            {portfolio.critical_risk_count}
          </div>
        </div>

        {/* High Count */}
        <div className={styles.metric}>
          <div className={styles.label}>High</div>
          <div className={styles.value} style={{ color: '#f97316' }}>
            {portfolio.high_risk_count}
          </div>
        </div>

        {/* Risk Velocity */}
        <div className={styles.metric}>
          <div className={styles.label}>Risk Velocity (30d)</div>
          <div className={styles.trend}>
            <span className={styles.trendIcon}>{trend.icon}</span>
            <span className={styles.trendLabel}>{trend.label}</span>
          </div>
          <div className={styles.velocityValue}>{portfolio.risk_velocity_30d} new</div>
        </div>
      </div>
    </div>
  );
}