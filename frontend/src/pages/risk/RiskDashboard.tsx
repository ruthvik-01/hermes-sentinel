import { useState, useEffect } from 'react';
import { 
  RiskCard, 
  RiskHeatmapVisualization, 
  SeverityDistribution, 
  PortfolioMetrics 
} from '../components/risk';
import type { Risk, PortfolioRisk } from '../types/risk';
import styles from './RiskDashboard.module.css';

export function RiskDashboard() {
  const [risks, setRisks] = useState<Risk[]>([]);
  const [portfolio, setPortfolio] = useState<PortfolioRisk | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [registerId, setRegisterId] = useState<string>('default');

  useEffect(() => {
    // Mock data for demonstration
    const fetchData = async () => {
      try {
        // Mock risks data
        const mockRisks: Risk[] = [
          {
            id: '1',
            title: 'SQL Injection in Login Module',
            description: 'Unsanitized user input allows SQL injection attacks on authentication endpoint',
            severity: 'critical',
            score: 9.8,
            category: 'injection',
            status: 'identified',
            cvss_score: 9.8,
            priority_score: 95.5,
            remediation_effort: 'medium',
            created_at: new Date().toISOString(),
          },
          {
            id: '2',
            title: 'Missing Rate Limiting',
            description: 'API endpoints lack rate limiting protection',
            severity: 'high',
            score: 7.5,
            category: 'security_misconfiguration',
            status: 'verified',
            cvss_score: 7.5,
            priority_score: 82.3,
            remediation_effort: 'low',
            created_at: new Date().toISOString(),
          },
          {
            id: '3',
            title: 'Insecure Deserialization',
            description: 'Deserialization of untrusted data in user input processing',
            severity: 'high',
            score: 8.1,
            category: 'insecure_deserialization',
            status: 'identified',
            cvss_score: 8.1,
            priority_score: 88.9,
            remediation_effort: 'high',
            created_at: new Date().toISOString(),
          },
          {
            id: '4',
            title: 'Weak Password Policy',
            description: 'Password policy does not enforce complexity requirements',
            severity: 'medium',
            score: 5.3,
            category: 'broken_authentication',
            status: 'mitigated',
            cvss_score: 5.3,
            priority_score: 45.2,
            remediation_effort: 'low',
            created_at: new Date().toISOString(),
          },
          {
            id: '5',
            title: 'Missing Security Headers',
            description: 'HTTP security headers are not implemented',
            severity: 'low',
            score: 3.7,
            category: 'security_misconfiguration',
            status: 'identified',
            cvss_score: 3.7,
            priority_score: 25.4,
            remediation_effort: 'low',
            created_at: new Date().toISOString(),
          },
        ];

        const mockPortfolio: PortfolioRisk = {
          portfolio_risk_score: 7.2,
          risk_level: 'high',
          total_open_risks: 4,
          severity_distribution: {
            critical: 1,
            high: 2,
            medium: 1,
            low: 1,
            info: 0,
          },
          critical_risk_count: 1,
          high_risk_count: 2,
          risk_velocity_30d: 3,
        };

        setRisks(mockRisks);
        setPortfolio(mockPortfolio);
      } catch (err) {
        setError('Failed to load risk data');
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, [registerId]);

  if (loading) {
    return (
      <div className={styles.loading}>
        <div className={styles.spinner} />
        <p>Loading risk intelligence...</p>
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
      <header className={styles.header}>
        <h1 className={styles.title}>Risk Intelligence</h1>
        <p className={styles.subtitle}>Security Risk Assessment & Management</p>
      </header>

      <div className={styles.grid}>
        {/* Portfolio Metrics */}
        <div className={styles.metricsSection}>
          {portfolio && <PortfolioMetrics portfolio={portfolio} />}
        </div>

        {/* Severity Distribution */}
        <div className={styles.distributionSection}>
          {portfolio && (
            <SeverityDistribution 
              distribution={portfolio.severity_distribution} 
              total={portfolio.total_open_risks}
            />
          )}
        </div>
      </div>

      {/* Risk Heatmap */}
      <div className={styles.heatmapSection}>
        <RiskHeatmapVisualization registerId={registerId} />
      </div>

      {/* Priority Risks */}
      <div className={styles.risksSection}>
        <h2 className={styles.sectionTitle}>Priority Risks</h2>
        <div className={styles.risksList}>
          {risks
            .sort((a, b) => b.priority_score - a.priority_score)
            .map((risk) => (
              <RiskCard key={risk.id} risk={risk} />
            ))}
        </div>
      </div>
    </div>
  );
}