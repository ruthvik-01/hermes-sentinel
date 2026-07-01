import type { Risk } from '../../types/risk';
import styles from './RiskCard.module.css';

interface RiskCardProps {
  risk: Risk;
  onClick?: (risk: Risk) => void;
  compact?: boolean;
}

export function RiskCard({ risk, onClick, compact = false }: RiskCardProps) {
  const severityColors: Record<string, string> = {
    critical: '#ef4444',
    high: '#f97316',
    medium: '#eab308',
    low: '#22c55e',
    info: '#6b7280',
  };

  const severityIcons: Record<string, string> = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🟢',
    info: '⚪',
  };

  if (compact) {
    return (
      <div 
        className={styles.compactCard}
        onClick={() => onClick?.(risk)}
        style={{ borderLeftColor: severityColors[risk.severity] }}
      >
        <div className={styles.compactHeader}>
          <span className={styles.severityIcon}>{severityIcons[risk.severity]}</span>
          <span className={styles.score}>{risk.score.toFixed(1)}</span>
        </div>
        <div className={styles.compactTitle}>{risk.title}</div>
        <div className={styles.compactCategory}>{risk.category}</div>
      </div>
    );
  }

  return (
    <div 
      className={styles.card}
      onClick={() => onClick?.(risk)}
    >
      <div 
        className={styles.severityBar}
        style={{ backgroundColor: severityColors[risk.severity] }}
      />
      
      <div className={styles.content}>
        <div className={styles.header}>
          <div className={styles.titleSection}>
            <span className={styles.severityIcon}>{severityIcons[risk.severity]}</span>
            <h3 className={styles.title}>{risk.title}</h3>
          </div>
          <div className={styles.scoreBadge} style={{ 
            backgroundColor: severityColors[risk.severity] + '20',
            borderColor: severityColors[risk.severity]
          }}>
            {risk.score.toFixed(1)}
          </div>
        </div>

        <p className={styles.description}>{risk.description}</p>

        <div className={styles.details}>
          <div className={styles.detail}>
            <span className={styles.label}>Category</span>
            <span className={styles.value}>{risk.category}</span>
          </div>
          {risk.cvss_score && (
            <div className={styles.detail}>
              <span className={styles.label}>CVSS</span>
              <span className={styles.value}>{risk.cvss_score}</span>
            </div>
          )}
          <div className={styles.detail}>
            <span className={styles.label}>Priority</span>
            <span className={styles.value}>{risk.priority_score.toFixed(1)}</span>
          </div>
          <div className={styles.detail}>
            <span className={styles.label}>Status</span>
            <span className={`${styles.status} ${styles[risk.status]}`}>
              {risk.status}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}