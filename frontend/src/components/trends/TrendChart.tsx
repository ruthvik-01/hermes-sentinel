import { useState, useEffect } from 'react';
import type { TrendDataPoint, TrendAnalysis } from '../../types/trend';
import styles from './TrendChart.module.css';

// Simple line chart component using SVG
interface TrendChartProps {
  data: TrendDataPoint[];
  title: string;
  color?: string;
  height?: number;
  showGrid?: boolean;
  analysis?: TrendAnalysis;
}

export function TrendChart({ 
  data, 
  title, 
  color = '#3b82f6', 
  height = 200,
  showGrid = true,
  analysis 
}: TrendChartProps) {
  const [hoveredPoint, setHoveredPoint] = useState<TrendDataPoint | null>(null);

  if (!data || data.length === 0) {
    return (
      <div className={styles.container}>
        <h3 className={styles.title}>{title}</h3>
        <div className={styles.noData}>No data available</div>
      </div>
    );
  }

  const width = 100;
  const padding = 10;
  const chartWidth = width - padding * 2;
  const chartHeight = height - padding * 2;

  const values = data.map(d => d.value);
  const minValue = Math.min(...values);
  const maxValue = Math.max(...values);
  const valueRange = maxValue - minValue || 1;

  const points = data.map((d, i) => {
    const x = padding + (i / (data.length - 1)) * chartWidth;
    const y = height - padding - ((d.value - minValue) / valueRange) * chartHeight;
    return { x, y, data: d };
  });

  const pathD = points.reduce((acc, point, i) => {
    if (i === 0) return `M ${point.x} ${point.y}`;
    return `${acc} L ${point.x} ${point.y}`;
  }, '');

  const getTrendIndicator = () => {
    if (!analysis) return null;
    const trendColors: Record<string, string> = {
      increasing: '#f97316',
      decreasing: '#22c55e',
      stable: '#64748b',
      volatile: '#8b5cf6',
      spiking: '#ef4444',
      plunging: '#22c55e'
    };
    
    return (
      <div className={styles.trendIndicator} style={{ color: trendColors[analysis.direction] || '#64748b' }}>
        <span className={styles.trendIcon}>
          {analysis.direction === 'increasing' ? '↑' : 
           analysis.direction === 'decreasing' ? '↓' :
           analysis.direction === 'spiking' ? '↗' :
           analysis.direction === 'plunging' ? '↘' : '→'}
        </span>
        <span className={styles.trendText}>{analysis.direction}</span>
      </div>
    );
  };

  return (
    <div className={styles.container}>
      <div className={styles.header}>
        <h3 className={styles.title}>{title}</h3>
        {getTrendIndicator()}
      </div>
      
      <svg 
        viewBox={`0 0 ${width} ${height}`}
        className={styles.chart}
        preserveAspectRatio="none"
      >
        {/* Grid lines */}
        {showGrid && (
          <g className={styles.grid}>
            {[0, 0.25, 0.5, 0.75, 1].map(t => (
              <line
                key={t}
                x1={padding}
                x2={width - padding}
                y1={height - padding - t * chartHeight}
                y2={height - padding - t * chartHeight}
                className={styles.gridLine}
              />
            ))}
          </g>
        )}

        {/* Area under line */}
        <defs>
          <linearGradient id={`gradient-${title.replace(/\s/g, '-')}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.3} />
            <stop offset="100%" stopColor={color} stopOpacity={0.05} />
          </linearGradient>
        </defs>
        
        <polygon
          points={`${points[0].x},${height - padding} ${points.map(p => `${p.x},${p.y}`).join(' ')} ${points[points.length - 1].x},${height - padding}`}
          fill={`url(#gradient-${title.replace(/\s/g, '-')})`}
        />

        {/* Line */}
        <path
          d={pathD}
          fill="none"
          stroke={color}
          strokeWidth="0.5"
          className={styles.line}
        />

        {/* Data points */}
        {points.map((point, i) => (
          <circle
            key={i}
            cx={point.x}
            cy={point.y}
            r={hoveredPoint === point.data ? "2" : "1"}
            fill={color}
            className={styles.dataPoint}
            onMouseEnter={() => setHoveredPoint(point.data)}
            onMouseLeave={() => setHoveredPoint(null)}
          />
        ))}

        {/* Hover tooltip */}
        {hoveredPoint && points.find(p => p.data === hoveredPoint) && (
          <g transform={`translate(${points.find(p => p.data === hoveredPoint)!.x + 2}, ${points.find(p => p.data === hoveredPoint)!.y - 5})`}>
            <rect
              x="0"
              y="-12"
              width="30"
              height="10"
              rx="1"
              fill="#1e293b"
              opacity="0.9"
            />
            <text
              x="15"
              y="-5"
              textAnchor="middle"
              fontSize="3"
              fill="#f8fafc"
              className={styles.tooltipText}
            >
              {hoveredPoint.value.toFixed(2)}
            </text>
          </g>
        )}
      </svg>

      {/* Stats */}
      <div className={styles.stats}>
        <div className={styles.stat}>
          <span className={styles.statLabel}>Min</span>
          <span className={styles.statValue}>{minValue.toFixed(2)}</span>
        </div>
        <div className={styles.stat}>
          <span className={styles.statLabel}>Max</span>
          <span className={styles.statValue}>{maxValue.toFixed(2)}</span>
        </div>
        <div className={styles.stat}>
          <span className={styles.statLabel}>Avg</span>
          <span className={styles.statValue}>
            {(values.reduce((a, b) => a + b, 0) / values.length).toFixed(2)}
          </span>
        </div>
        {analysis && (
          <div className={styles.stat}>
            <span className={styles.statLabel}>Slope</span>
            <span className={styles.statValue}>{analysis.slope.toFixed(4)}</span>
          </div>
        )}
      </div>
    </div>
  );
}
