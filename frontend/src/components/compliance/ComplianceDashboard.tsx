import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Paper,
  Typography,
  Card,
  CardContent,
  LinearProgress,
  Chip,
  IconButton,
  Tooltip,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Button,
  Alert,
  Tabs,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Badge,
  Divider,
  List,
  ListItem,
  ListItemText
} from '@mui/material';
import {
  Gavel as ComplianceIcon,
  Assessment as AssessmentIcon,
  CheckCircle as CheckCircleIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  Refresh as RefreshIcon,
  TrendingUp as TrendingUpIcon,
  TrendingDown as TrendingDownIcon,
  Policy as PolicyIcon,
  VerifiedUser as VerifiedIcon,
  Security as SecurityIcon
} from '@mui/icons-material';
import { trendsApi } from '../../services/trendsApi';
import GapAnalysis from './GapAnalysis';
import { useTheme } from '@mui/material/styles';

interface ComplianceFramework {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  totalControls: number;
  compliantControls: number;
  nonCompliantControls: number;
  notApplicableControls: number;
  status: 'compliant' | 'non_compliant' | 'in_progress';
  lastAssessed: string;
  nextAssessmentDue: string;
}

interface ControlItem {
  id: string;
  frameworkId: string;
  name: string;
  description: string;
  category: string;
  status: 'compliant' | 'non_compliant' | 'partial' | 'not_applicable';
  severity: 'critical' | 'high' | 'medium' | 'low';
  evidenceCount: number;
  findingCount: number;
}

interface ComplianceTrend {
  date: string;
  compliant: number;
  nonCompliant: number;
  partial: number;
}

const ComplianceDashboard: React.FC = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(false);
  const [selectedFramework, setSelectedFramework] = useState<string>('all');
  const [activeTab, setActiveTab] = useState(0);
  const [frameworks, setFrameworks] = useState<ComplianceFramework[]>([]);
  const [controls, setControls] = useState<ControlItem[]>([]);
  const [trends, setTrends] = useState<ComplianceTrend[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchComplianceData();
  }, [selectedFramework]);

  const fetchComplianceData = async () => {
    setLoading(true);
    try {
      // This would be replaced with actual API calls
      const mockFrameworks: ComplianceFramework[] = [
        {
          id: 'soc2',
          name: 'SOC 2',
          version: '2017',
          description: 'Service Organization Control 2',
          category: 'Security & Privacy',
          totalControls: 64,
          compliantControls: 48,
          nonCompliantControls: 12,
          notApplicableControls: 4,
          status: 'in_progress',
          lastAssessed: '2024-06-15',
          nextAssessmentDue: '2024-09-15'
        },
        {
          id: 'iso27001',
          name: 'ISO 27001',
          version: '2022',
          description: 'Information Security Management',
          category: 'Security',
          totalControls: 114,
          compliantControls: 98,
          nonCompliantControls: 16,
          notApplicableControls: 0,
          status: 'compliant',
          lastAssessed: '2024-05-20',
          nextAssessmentDue: '2024-11-20'
        },
        {
          id: 'gdpr',
          name: 'GDPR',
          version: '2016/679',
          description: 'Data Protection Regulation',
          category: 'Privacy',
          totalControls: 99,
          compliantControls: 87,
          nonCompliantControls: 8,
          notApplicableControls: 4,
          status: 'in_progress',
          lastAssessed: '2024-06-01',
          nextAssessmentDue: '2024-12-01'
        },
        {
          id: 'hipaa',
          name: 'HIPAA',
          version: '2013',
          description: 'Health Insurance Portability',
          category: 'Healthcare',
          totalControls: 42,
          compliantControls: 38,
          nonCompliantControls: 4,
          notApplicableControls: 0,
          status: 'compliant',
          lastAssessed: '2024-04-10',
          nextAssessmentDue: '2024-10-10'
        }
      ];

      const mockControls: ControlItem[] = [
        {
          id: 'CC6.1',
          frameworkId: 'soc2',
          name: 'Logical Access Security',
          description: 'Logical access to system components is restricted',
          category: 'Access Control',
          status: 'compliant',
          severity: 'high',
          evidenceCount: 12,
          findingCount: 0
        },
        {
          id: 'CC6.2',
          frameworkId: 'soc2',
          name: 'Prior to Access',
          description: 'Access is granted based on authorization',
          category: 'Access Control',
          status: 'partial',
          severity: 'critical',
          evidenceCount: 8,
          findingCount: 3
        },
        {
          id: 'A.9.1.2',
          frameworkId: 'iso27001',
          name: 'Access to Networks',
          description: 'Access to networks and network services',
          category: 'Access Control',
          status: 'compliant',
          severity: 'high',
          evidenceCount: 15,
          findingCount: 0
        },
        {
          id: 'A.9.2.3',
          frameworkId: 'iso27001',
          name: 'Management of Privileged Access Rights',
          description: 'Allocation and use of privileged access rights',
          category: 'Access Control',
          status: 'non_compliant',
          severity: 'critical',
          evidenceCount: 5,
          findingCount: 5
        }
      ];

      const filteredControls = selectedFramework === 'all' 
        ? mockControls 
        : mockControls.filter(c => c.frameworkId === selectedFramework);

      setFrameworks(mockFrameworks);
      setControls(filteredControls);
      setError(null);
    } catch (err) {
      setError('Failed to load compliance data');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = () => {
    fetchComplianceData();
  };

  const handleTabChange = (event: React.SyntheticEvent, newValue: number) => {
    setActiveTab(newValue);
  };

  const getOverallCompliance = () => {
    const total = frameworks.reduce((sum, f) => sum + f.totalControls, 0);
    const compliant = frameworks.reduce((sum, f) => sum + f.compliantControls, 0);
    return total > 0 ? Math.round((compliant / total) * 100) : 0;
  };

  const getComplianceByFramework = (framework: ComplianceFramework) => {
    const applicable = framework.totalControls - framework.notApplicableControls;
    return applicable > 0 ? Math.round((framework.compliantControls / applicable) * 100) : 0;
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'compliant':
        return 'success';
      case 'non_compliant':
        return 'error';
      case 'in_progress':
        return 'warning';
      default:
        return 'default';
    }
  };

  const getControlStatusColor = (status: string) => {
    switch (status) {
      case 'compliant':
        return theme.palette.success.main;
      case 'non_compliant':
        return theme.palette.error.main;
      case 'partial':
        return theme.palette.warning.main;
      case 'not_applicable':
        return theme.palette.grey[500];
      default:
        return theme.palette.grey[500];
    }
  };

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h4" component="h1" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <ComplianceIcon color="primary" />
          Compliance Dashboard
        </Typography>
        <Box sx={{ display: 'flex', gap: 2 }}>
          <FormControl variant="outlined" size="small" sx={{ minWidth: 180 }}>
            <InputLabel>Framework</InputLabel>
            <Select
              value={selectedFramework}
              onChange={(e) => setSelectedFramework(e.target.value)}
              label="Framework"
            >
              <MenuItem value="all">All Frameworks</MenuItem>
              {frameworks.map((fw) => (
                <MenuItem key={fw.id} value={fw.id}>{fw.name}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <Tooltip title="Refresh Data">
            <IconButton onClick={handleRefresh} disabled={loading}>
              <RefreshIcon />
            </IconButton>
          </Tooltip>
        </Box>
      </Box>

      {loading && <LinearProgress sx={{ mb: 2 }} />}
      
      {error && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {error}
        </Alert>
      )}

      {/* Overall Compliance Score */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Grid container spacing={3} alignItems="center">
          <Grid item xs={12} md={4}>
            <Box>
              <Typography color="textSecondary" gutterBottom>
                Overall Compliance Score
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="h2" component="div">
                  {getOverallCompliance()}%
                </Typography>
                <Box>
                  {getOverallCompliance() >= 90 ? (
                    <Chip size="small" icon={<CheckCircleIcon />} label="Compliant" color="success" />
                  ) : getOverallCompliance() >= 70 ? (
                    <Chip size="small" icon={<WarningIcon />} label="In Progress" color="warning" />
                  ) : (
                    <Chip size="small" icon={<ErrorIcon />} label="At Risk" color="error" />
                  )}
                </Box>
              </Box>
              <LinearProgress
                variant="determinate"
                value={getOverallCompliance()}
                sx={{ mt: 2, height: 10, borderRadius: 5 }}
                color={getOverallCompliance() >= 90 ? 'success' : getOverallCompliance() >= 70 ? 'warning' : 'error'}
              />
            </Box>
          </Grid>
          <Grid item xs={12} md={8}>
            <Grid container spacing={2}>
              {frameworks.map((framework) => (
                <Grid item xs={6} md={3} key={framework.id}>
                  <Card variant="outlined">
                    <CardContent sx={{ p: 2, '&:last-child': { pb: 2 } }}>
                      <Typography variant="subtitle2" noWrap>
                        {framework.name}
                      </Typography>
                      <Typography variant="h5" sx={{ mt: 1 }}>
                        {getComplianceByFramework(framework)}%
                      </Typography>
                      <LinearProgress
                        variant="determinate"
                        value={getComplianceByFramework(framework)}
                        size="small"
                        sx={{ mt: 1, height: 6, borderRadius: 3 }}
                        color={getComplianceByFramework(framework) >= 90 ? 'success' : 'warning'}
                      />
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </Grid>
        </Grid>
      </Paper>

      {/* Tabs Section */}
      <Paper sx={{ mb: 3 }}>
        <Tabs value={activeTab} onChange={handleTabChange}>
          <Tab icon={<AssessmentIcon />} label="Frameworks" />
          <Tab icon={<PolicyIcon />} label="Controls" />
          <Tab icon={<TrendingUpIcon />} label="Gap Analysis" />
          <Tab icon={<VerifiedIcon />} label="Evidence" />
        </Tabs>

        {/* Frameworks Tab */}
        {activeTab === 0 && (
          <Box sx={{ p: 3 }}>
            <Table>
              <TableHead>
                <TableRow>
                  <TableCell>Framework</TableCell>
                  <TableCell>Version</TableCell>
                  <TableCell>Category</TableCell>
                  <TableCell>Total Controls</TableCell>
                  <TableCell>Compliant</TableCell>
                  <TableCell>Non-Compliant</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Last Assessed</TableCell>
                  <TableCell>Next Due</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {frameworks.map((framework) => (
                  <TableRow key={framework.id} hover>
                    <TableCell>
                      <Typography variant="subtitle2">{framework.name}</Typography>
                      <Typography variant="caption" color="textSecondary">
                        {framework.description}
                      </Typography>
                    </TableCell>
                    <TableCell>{framework.version}</TableCell>
                    <TableCell>{framework.category}</TableCell>
                    <TableCell>{framework.totalControls}</TableCell>
                    <TableCell>
                      <Chip 
                        size="small" 
                        label={framework.compliantControls} 
                        color="success" 
                        variant="outlined"
                      />
                    </TableCell>
                    <TableCell>
                      <Chip 
                        size="small" 
                        label={framework.nonCompliantControls} 
                        color={framework.nonCompliantControls > 0 ? 'error' : 'default'}
                        variant="outlined"
                      />
                    </TableCell>
                    <TableCell>
                      <Chip 
                        size="small" 
                        label={framework.status.replace('_', ' ')}
                        color={getStatusColor(framework.status)}
                      />
                    </TableCell>
                    <TableCell>{new Date(framework.lastAssessed).toLocaleDateString()}</TableCell>
                    <TableCell>{new Date(framework.nextAssessmentDue).toLocaleDateString()}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}

        {/* Controls Tab */}
        {activeTab === 1 && (
          <Box sx={{ p: 3 }}>
            <Table>
              <TableHead>
                <TableRow>
                  <TableCell>Control ID</TableCell>
                  <TableCell>Name</TableCell>
                  <TableCell>Category</TableCell>
                  <TableCell>Severity</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Evidence</TableCell>
                  <TableCell>Findings</TableCell>
                  <TableCell>Actions</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {controls.map((control) => (
                  <TableRow key={control.id} hover>
                    <TableCell>
                      <Typography variant="subtitle2" fontFamily="monospace">
                        {control.id}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="subtitle2">{control.name}</Typography>
                      <Typography variant="caption" color="textSecondary">
                        {control.description.substring(0, 50)}...
                      </Typography>
                    </TableCell>
                    <TableCell>{control.category}</TableCell>
                    <TableCell>
                      <Chip 
                        size="small" 
                        label={control.severity}
                        color={control.severity === 'critical' ? 'error' : 'warning'}
                      />
                    </TableCell>
                    <TableCell>
                      <Chip
                        size="small"
                        label={control.status.replace('_', ' ')}
                        sx={{
                          backgroundColor: getControlStatusColor(control.status),
                          color: 'white',
                          textTransform: 'capitalize'
                        }}
                      />
                    </TableCell>
                    <TableCell>
                      <Badge badgeContent={control.evidenceCount} color="primary">
                        <VerifiedIcon color="action" />
                      </Badge>
                    </TableCell>
                    <TableCell>
                      {control.findingCount > 0 ? (
                        <Badge badgeContent={control.findingCount} color="error">
                          <SecurityIcon color="action" />
                        </Badge>
                      ) : (
                        '-'
                      )}
                    </TableCell>
                    <TableCell>
                      <Button size="small" variant="outlined">
                        View Details
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}

        {/* Gap Analysis Tab */}
        {activeTab === 2 && (
          <Box sx={{ p: 3 }}>
            <GapAnalysis />
          </Box>
        )}

        {/* Evidence Tab */}
        {activeTab === 3 && (
          <Box sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Compliance Evidence
            </Typography>
            <Typography variant="body2" color="text.secondary">
              Evidence collection and management features will be implemented here.
            </Typography>
          </Box>
        )}
      </Paper>
    </Box>
  );
};

export default ComplianceDashboard;
