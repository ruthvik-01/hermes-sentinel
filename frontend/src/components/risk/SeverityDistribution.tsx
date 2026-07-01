import styles from './SeverityDistribution.module.css';

interface SeverityData {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface SeverityDistributionProps {
  distribution: SeverityData;
  total: number;
}

export function SeverityDistribution({ distribution, total }: SeverityDistributionProps) {
  const severities = [
    { key: 'critical', label: 'Critical', color: '#ef4444' },
    { key: 'high', label: 'High', color: '#f97316' },
    { key: 'medium', label: 'Medium', color: '#eab308' },
    { key: 'low', label: 'Low', color: '#22c55e' },
    { key: 'info', label: 'Info', color: '#6b7280' },
  ] as const;

  return (
    <div className={styles.container}>
      <h3 className={styles.title}>Severity Distribution</h3>
      
      <div className={styles.chart}>
        {severities.map(({ key, label, color }) => {
          const count = distribution[key as keyof SeverityData] || 0;
          const percentage = total > 0 ? (count / total) * 100 : 0;

          return (
            <div key={key} className={styles.segment}>
              <div className={styles.barWrapper}>
                <div
                  className={styles.bar}
                  style={{
                    height: `${Math.max(percentage, 4)}%`,
                    backgroundColor: color,
                  }}
                />
                <span className={styles.count}>{count}</span>
              </div>
              <div className={styles.label} style={{ color }}>
                {label}
              </div>
            </div>
          );
        })}
      </div>
      
      <div className={styles.summary}>
        <div className={styles.summaryItem}>
          <span className={styles.summaryLabel}>Total Risks</span>
          <span className={styles.summaryValue}>{total}</span>
        </div>
        <div className={styles.summaryItem}>
          <span className={styles.summaryLabel}>Critical + High</span>
          <span className={styles.summaryValue} style={{ color: '#ef4444' }}>
            {(distribution.critical || 0) + (distribution.high || 0)}
          </span>
        </div>
      </div>
    </div>
  );
}