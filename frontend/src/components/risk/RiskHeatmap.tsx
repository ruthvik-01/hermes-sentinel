import { useState, useEffect } from 'react';
import type { RiskHeatmap } from '../../types/risk';
import styles from './RiskHeatmap.module.css';

interface RiskHeatmapProps {
  registerId: string;
}

export function RiskHeatmapVisualization({ registerId }: RiskHeatmapProps) {
  const [heatmap, setHeatmap] = useState<RiskHeatmap | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // This would fetch actual data from the API
    // For now using mock data
    const fetchHeatmap = async () => {
      try {
        // Mock heatmap data
        const mockHeatmap: RiskHeatmap = {
          matrix: [
            [[], [], ['risk1'], ['risk2', 'risk3'], ['risk4']],
            [[], ['risk5'], ['risk6'], ['risk7'], ['risk8']],
            [['risk9'], ['risk10', 'risk11'], ['risk12'], ['risk13'], ['risk14']],
            [['risk15'], ['risk16'], ['risk17'], ['risk18'], ['risk19']],
            [['risk20'], [], [], ['risk21'], ['risk22']],
          ],
          labels: {
            likelihood: ['Rare', 'Unlikely', 'Possible', 'Likely', 'Certain'],
            impact: ['Negligible', 'Minor', 'Moderate', 'Major', 'Catastrophic'],
          },
        };
        
        setHeatmap(mockHeatmap);
      } catch (err) {
        setError('Failed to load heatmap data');
      } finally {
        setLoading(false);
      }
    };

    fetchHeatmap();
  }, [registerId]);

  if (loading) return <div className={styles.loading}>Loading heatmap...</div>;
  if (error) return <div className={styles.error}>{error}</div>;
  if (!heatmap) return null;

  const getCellIntensity = (cell: string[]) => {
    const count = cell.length;
    if (count === 0) return 0;
    if (count === 1) return 0.3;
    if (count <= 3) return 0.5;
    return 0.8;
  };

  return (
    <div className={styles.container}>
      <h3 className={styles.title}>Risk Heatmap</h3>
      <p className={styles.subtitle}>Likelihood vs Impact Analysis</p>
      
      <div className={styles.heatmapWrapper}>
        <div className={styles.yAxis}>
          {heatmap.labels.impact.map((label, i) => (
            <div key={label} className={styles.yLabel}>
              {label}
            </div>
          ))}
        </div>
        
        <div className={styles.gridContainer}>
          <div className={styles.grid}>
            {heatmap.matrix.map((row, rowIndex) => (
              <div key={rowIndex} className={styles.row}>
                {row.map((cell, cellIndex) => {
                  const intensity = getCellIntensity(cell);
                  return (
                    <div
                      key={cellIndex}
                      className={styles.cell}
                      style={{
                        backgroundColor: `rgba(239, 68, 68, ${intensity})`,
                      }}
                      title={`${cell.length} risks`}
                    >
                      {cell.length > 0 && (
                        <span className={styles.cellCount}>{cell.length}</span>
                      )}
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
          
          <div className={styles.xAxis}>
            {heatmap.labels.likelihood.map((label) => (
              <div key={label} className={styles.xLabel}>
                {label}
              </div>
            ))}
          </div>
        </div>
      </div>
      
      <div className={styles.legend}>
        <span>Low Risk</span>
        <div className={styles.gradient} />
        <span>High Risk</span>
      </div>
    </div>
  );
}