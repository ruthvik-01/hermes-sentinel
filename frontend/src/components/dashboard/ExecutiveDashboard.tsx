import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { 
  AlertCircle, 
  TrendingUp, 
  TrendingDown, 
  Shield, 
  AlertTriangle, 
  CheckCircle,
  Cloud,
  Server,
  Users,
  Clock
} from 'lucide-react';

interface SecurityScore {
  overall: number;
  application: number;
  cloud: number;
  infrastructure: number;
  identity: number;
  trend: 'improving' | 'declining' | 'stable';
}

interface RiskMetric {
  name: string;
  value: number;
  change: number;
  status: 'critical' | 'high' | 'medium' | 'low';
}

interface ExecutiveSummary {
  assessmentCount: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  avgRemediationTime: number;
  complianceScore: number;
}

interface ExecutiveDashboardProps {
  assessmentId?: string;
}

export const ExecutiveDashboard: React.FC<ExecutiveDashboardProps> = ({ assessmentId }) => {
  const [score, setScore] = useState<SecurityScore | null>(null);
  const [summary, setSummary] = useState<ExecutiveSummary | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Simulate API call
    setTimeout(() => {
      setScore({
        overall: 72,
        application: 68,
        cloud: 78,
        infrastructure: 75,
        identity: 80,
        trend: 'improving'
      });
      setSummary({
        assessmentCount: 24,
        criticalFindings: 3,
        highFindings: 12,
        mediumFindings: 28,
        lowFindings: 45,
        avgRemediationTime: 4.2,
        complianceScore: 85
      });
      setLoading(false);
    }, 1000);
  }, [assessmentId]);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  const getTrendIcon = (trend: string) => {
    if (trend === 'improving') return <TrendingUp className="w-5 h-5 text-green-500" />;
    if (trend === 'declining') return <TrendingDown className="w-5 h-5 text-red-500" />;
    return <div className="w-5 h-5 text-gray-500">−</div>;
  };

  const getScoreColor = (score: number) => {
    if (score >= 80) return 'bg-green-500';
    if (score >= 60) return 'bg-yellow-500';
    if (score >= 40) return 'bg-orange-500';
    return 'bg-red-500';
  };

  const getScoreBadge = (score: number) => {
    if (score >= 80) return <Badge className="bg-green-100 text-green-800">Good</Badge>;
    if (score >= 60) return <Badge className="bg-yellow-100 text-yellow-800">Fair</Badge>;
    if (score >= 40) return <Badge className="bg-orange-100 text-orange-800">Poor</Badge>;
    return <Badge className="bg-red-100 text-red-800">Critical</Badge>;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-gray-900">Executive Security Dashboard</h1>
          <p className="text-gray-500 mt-1">Real-time security posture and risk metrics</p>
        </div>
        {score && (
          <div className="flex items-center gap-4">
            {getTrendIcon(score.trend)}
            <span className="text-sm text-gray-600">
              {score.trend === 'improving' ? 'Security Improving' : 
               score.trend === 'declining' ? 'Security Declining' : 'Security Stable'}
            </span>
          </div>
        )}
      </div>

      {/* Security Score Cards */}
      {score && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-600">Overall Score</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <span className="text-3xl font-bold">{score.overall}</span>
                {getScoreBadge(score.overall)}
              </div>
              <Progress value={score.overall} className="mt-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-600">Application</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <span className="text-2xl font-bold">{score.application}</span>
                <Shield className="w-5 h-5 text-blue-500" />
              </div>
              <Progress value={score.application} className="mt-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-600">Cloud</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <span className="text-2xl font-bold">{score.cloud}</span>
                <Cloud className="w-5 h-5 text-blue-500" />
              </div>
              <Progress value={score.cloud} className="mt-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-600">Infrastructure</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <span className="text-2xl font-bold">{score.infrastructure}</span>
                <Server className="w-5 h-5 text-blue-500" />
              </div>
              <Progress value={score.infrastructure} className="mt-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-gray-600">Identity</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <span className="text-2xl font-bold">{score.identity}</span>
                <Users className="w-5 h-5 text-blue-500" />
              </div>
              <Progress value={score.identity} className="mt-2" />
            </CardContent>
          </Card>
        </div>
      )}

      {/* Summary Stats */}
      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card className="border-l-4 border-red-500">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-gray-600">Critical Findings</p>
                  <p className="text-3xl font-bold text-red-600">{summary.criticalFindings}</p>
                </div>
                <AlertCircle className="w-8 h-8 text-red-500" />
              </div>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-orange-500">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-gray-600">High Findings</p>
                  <p className="text-3xl font-bold text-orange-600">{summary.highFindings}</p>
                </div>
                <AlertTriangle className="w-8 h-8 text-orange-500" />
              </div>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-blue-500">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-gray-600">Avg Remediation</p>
                  <p className="text-3xl font-bold text-blue-600">{summary.avgRemediationTime}d</p>
                </div>
                <Clock className="w-8 h-8 text-blue-500" />
              </div>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-green-500">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-gray-600">Compliance</p>
                  <p className="text-3xl font-bold text-green-600">{summary.complianceScore}%</p>
                </div>
                <CheckCircle className="w-8 h-8 text-green-500" />
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Risk Distribution */}
      <Card>
        <CardHeader>
          <CardTitle>Risk Distribution</CardTitle>
        </CardHeader>
        <CardContent>
          {summary && (
            <div className="space-y-4">
              <div className="flex items-center gap-4">
                <span className="w-20 text-sm font-medium text-red-600">Critical</span>
                <div className="flex-1">
                  <Progress value={(summary.criticalFindings / (summary.criticalFindings + summary.highFindings + summary.mediumFindings + summary.lowFindings)) * 100} className="bg-red-100" />
                </div>
                <span className="w-12 text-right font-medium">{summary.criticalFindings}</span>
              </div>
              <div className="flex items-center gap-4">
                <span className="w-20 text-sm font-medium text-orange-600">High</span>
                <div className="flex-1">
                  <Progress value={(summary.highFindings / (summary.criticalFindings + summary.highFindings + summary.mediumFindings + summary.lowFindings)) * 100} className="bg-orange-100" />
                </div>
                <span className="w-12 text-right font-medium">{summary.highFindings}</span>
              </div>
              <div className="flex items-center gap-4">
                <span className="w-20 text-sm font-medium text-yellow-600">Medium</span>
                <div className="flex-1">
                  <Progress value={(summary.mediumFindings / (summary.criticalFindings + summary.highFindings + summary.mediumFindings + summary.lowFindings)) * 100} className="bg-yellow-100" />
                </div>
                <span className="w-12 text-right font-medium">{summary.mediumFindings}</span>
              </div>
              <div className="flex items-center gap-4">
                <span className="w-20 text-sm font-medium text-blue-600">Low</span>
                <div className="flex-1">
                  <Progress value={(summary.lowFindings / (summary.criticalFindings + summary.highFindings + summary.mediumFindings + summary.lowFindings)) * 100} className="bg-blue-100" />
                </div>
                <span className="w-12 text-right font-medium">{summary.lowFindings}</span>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

export default ExecutiveDashboard;
