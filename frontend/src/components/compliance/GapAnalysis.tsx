import React, { useState, useEffect } from 'react';
import {
  Box,
  Paper,
  Typography,
  Grid,
  Card,
  CardContent,
  Chip,
  IconButton,
  Tooltip,
  Button,
  LinearProgress,
  Divider,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Alert,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Stepper,
  Step,
  StepLabel,
  StepContent,
  Rating,
  Avatar,
  Accordion,
  AccordionSummary,
  AccordionDetails
} from '@mui/material';
import {
  ExpandMore as ExpandMoreIcon,
  CompareArrows as CompareIcon,
  TrendingUp as TrendingUpIcon,
  TrendingDown as TrendingDownIcon,
  ErrorOutline as ErrorIcon,
  Warning as WarningIcon,
  CheckCircle as CheckCircleIcon,
  Assignment as AssignmentIcon,
  Schedule as ScheduleIcon,
  Lightbulb as LightbulbIcon,
  CloudDownload as DownloadIcon,
  Share as ShareIcon,
  Analytics as AnalyticsIcon,
  Assessment as AssessmentIcon,
  ArrowForward as ArrowForwardIcon,
  ArrowUpward as ArrowUpIcon,
  ArrowDownward as ArrowDownIcon
} from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';

interface GapItem {
  id: string;
  frameworkId: string;
  frameworkName: string;
  controlId: string;
  controlName: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'in_progress' | 'remediated' | 'accepted';
  currentState: string;
  desiredState: string;
  gapDescription: string;
  impact: string;
  remediationSteps: string[];
  effort: 'low' | 'medium' | 'high';
  cost: 'low' | 'medium' | 'high';
  timeframe: string;
  owner: string;
  createdAt: string;
  targetDate: string;
  progress: number;
}

interface GapSummary {
  totalGaps: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  open: number;
  inProgress: number;
  remediated: number;
  accepted: number;
  avgRemediationTime: number;
}

const GapAnalysis: React.FC = () => {
  const theme = useTheme();
  const [gaps, setGaps] = useState<GapItem[]>([]);
  const [summary, setSummary] = useState<GapSummary>({
    totalGaps: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    open: 0,
    inProgress: 0,
    remediated: 0,
    accepted: 0,
    avgRemediationTime: 0
  });
  const [loading, setLoading] = useState(false);
  const [filterSeverity, setFilterSeverity] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');
  const [selectedFramework, setSelectedFramework] = useState<string>('all');
  const [selectedGap, setSelectedGap] = useState<GapItem | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);

  useEffect(() => {
    fetchGapData();
  }, []);

  const fetchGapData = async () => {
    setLoading(true);
    try {
      // Mock data - would be replaced with actual API call
      const mockGaps: GapItem[] = [
        {
          id: 'gap-001',
          frameworkId: 'soc2',
          frameworkName: 'SOC 2',
          controlId: 'CC6.1',
          controlName: 'Logical Access Security',
          severity: 'critical',
          status: 'open',
          currentState: 'No MFA enforced for privileged accounts',
          desiredState: 'All privileged accounts require MFA',
          gapDescription: 'Missing multi-factor authentication for administrative accounts',
          impact: 'High risk of unauthorized access to critical systems',
          remediationSteps: [
            'Enable MFA requirement in identity provider settings',
            'Identify all privileged accounts',
            'Enforce MFA policy for privileged access',
            'Document MFA exceptions and approvals'
          ],
          effort: 'medium',
          cost: 'low',
          timeframe: '2 weeks',
          owner: 'Security Team',
          createdAt: '2024-06-15',
          targetDate: '2024-06-29',
          progress: 0
        },
        {
          id: 'gap-002',
          frameworkId: 'iso27001',
          frameworkName: 'ISO 27001',
          controlId: 'A.9.2.3',
          controlName: 'Management of Privileged Access Rights',
          severity: 'high',
          status: 'in_progress',
          currentState: 'Privileged access reviews conducted annually',
          desiredState: 'Quarterly privileged access reviews',
          gapDescription: 'Privileged access reviews not frequent enough per policy',
          impact: 'Stale privileged access may persist longer than acceptable',
          remediationSteps: [
            'Update access review procedures',
            'Schedule quarterly reviews',
            'Automate review notifications',
            'Document review outcomes'
          ],
          effort: 'low',
          cost: 'low',
          timeframe: '1 week',
          owner: 'IT Governance',
          createdAt: '2024-06-10',
          targetDate: '2024-06-24',
          progress: 60
        },
        {
          id: 'gap-003',
          frameworkId: 'gdpr',
          frameworkName: 'GDPR',
          controlId: 'Art.32',
          controlName: 'Security of Processing',
          severity: 'medium',
          status: 'open',
          currentState: 'Encryption at rest not implemented for all databases',
          desiredState: 'All databases encrypted at rest',
          gapDescription: 'Legacy databases lack encryption at rest',
          impact: 'Data breach could expose customer PII',
          remediationSteps: [
            'Inventory unencrypted databases',
            'Plan encryption migration',
            'Test encryption impact',
            'Apply encryption to production'
          ],
          effort: 'high',
          cost: 'medium',
          timeframe: '1 month',
          owner: 'Database Team',
          createdAt: '2024-06-05',
          targetDate: '2024-07-05',
          progress: 0
        },
        {
          id: 'gap-004',
          frameworkId: 'soc2',
          frameworkName: 'SOC 2',
          controlId: 'CC7.2',
          controlName: 'System Monitoring',
          severity: 'high',
          status: 'remediated',
          currentState: 'SIEM logs retention 30 days',
          desiredState: 'SIEM logs retention 90 days',
          gapDescription: 'Log retention period insufficient for audit requirements',
          impact: 'Audit evidence may be insufficient',
          remediationSteps: [
            'Increase SIEM storage',
            'Update retention policies',
            'Document new retention settings'
          ],
          effort: 'medium',
          cost: 'medium',
          timeframe: '2 weeks',
          owner: 'Security Operations',
          createdAt: '2024-05-20',
          targetDate: '2024-06-03',
          progress: 100
        }
      ];

      const computedSummary: GapSummary = {
        totalGaps: mockGaps.length,
        critical: mockGaps.filter(g => g.severity === 'critical').length,
        high: mockGaps.filter(g => g.severity === 'high').length,
        medium: mockGaps.filter(g => g.severity === 'medium').length,
        low: mockGaps.filter(g => g.severity === 'low').length,
        open: mockGaps.filter(g => g.status === 'open').length,
        inProgress: mockGaps.filter(g => g.status === 'in_progress').length,
        remediated: mockGaps.filter(g => g.status === 'remediated').length,
        accepted: mockGaps.filter(g => g.status === 'accepted').length,
        avgRemediationTime: 14
      };

      setGaps(mockGaps);
      setSummary(computedSummary);
    } catch (error) {
      console.error('Failed to fetch gap analysis data:', error);
    } finally {
      setLoading(false);
    }
  };

  const filteredGaps = gaps.filter((gap) => {
    if (filterSeverity !== 'all' && gap.severity !== filterSeverity) return false;
    if (filterStatus !== 'all' && gap.status !== filterStatus) return false;
    if (selectedFramework !== 'all' && gap.frameworkId !== selectedFramework) return false;
    return true;
  });

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical':
        return theme.palette.error.dark;
      case 'high':
        return theme.palette.error.main;
      case 'medium':
        return theme.palette.warning.main;
      case 'low':
        return theme.palette.success.main;
      default:
        return theme.palette.grey[500];
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'remediated':
        return <CheckCircleIcon color="success" />;
      case 'in_progress':
        return <ScheduleIcon color="warning" />;
      case 'accepted':
        return <AssignmentIcon color="info" />;
      default:
        return <ErrorIcon color="error" />;
    }
  };

  const handleViewDetails = (gap: GapItem) => {
    setSelectedGap(gap);
    setDetailsOpen(true);
  };

  const handleCloseDetails = () => {
    setSelectedGap(null);
    setDetailsOpen(false);
  };

  return (
    <Box>
      {/* Gap Summary Section */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Total Gaps
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="h3">{summary.totalGaps}</Typography>
                <TrendingUpIcon color={summary.totalGaps > 0 ? 'error' : 'success'} />
              </Box>
              <Typography variant="caption" color="textSecondary">
                {summary.critical} critical gaps
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Open Gaps
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="h3" color={summary.open > 0 ? 'error' : 'success'}>
                  {summary.open}
                </Typography>
                <ErrorIcon color="error" />
              </Box>
              <Typography variant="caption" color="textSecondary">
                Require immediate attention
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                In Progress
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="h3" color="warning.main">
                  {summary.inProgress}
                </Typography>
                <ScheduleIcon color="warning" />
              </Box>
              <Typography variant="caption" color="textSecondary">
                Being remediated
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Remediated
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="h3" color="success.main">
                  {summary.remediated}
                </Typography>
                <CheckCircleIcon color="success" />
              </Box>
              <Typography variant="caption" color="textSecondary">
                Successfully closed
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Severity Distribution */}
        <Grid item xs={12}>
          <Paper sx={{ p: 2 }}>
            <Typography variant="subtitle2" gutterBottom>
              Gap Distribution by Severity
            </Typography>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
              <Box sx={{ flex: 1 }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="caption">Critical</Typography>
                  <Typography variant="caption">{summary.critical}</Typography>
                </Box>
                <LinearProgress
                  variant="determinate"
                  value={(summary.critical / summary.totalGaps) * 100 || 0}
                  sx={{ height: 8, borderRadius: 4, backgroundColor: theme.palette.error.light }}
                  color="error"
                />
              </Box>
              <Box sx={{ flex: 1 }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="caption">High</Typography>
                  <Typography variant="caption">{summary.high}</Typography>
                </Box>
                <LinearProgress
                  variant="determinate"
                  value={(summary.high / summary.totalGaps) * 100 || 0}
                  sx={{ height: 8, borderRadius: 4 }}
                  color="warning"
                />
              </Box>
              <Box sx={{ flex: 1 }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="caption">Medium</Typography>
                  <Typography variant="caption">{summary.medium}</Typography>
                </Box>
                <LinearProgress
                  variant="determinate"
                  value={(summary.medium / summary.totalGaps) * 100 || 0}
                  sx={{ height: 8, borderRadius: 4 }}
                  color="info"
                />
              </Box>
              <Box sx={{ flex: 1 }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="caption">Low</Typography>
                  <Typography variant="caption">{summary.low}</Typography>
                </Box>
                <LinearProgress
                  variant="determinate"
                  value={(summary.low / summary.totalGaps) * 100 || 0}
                  sx={{ height: 8, borderRadius: 4 }}
                  color="success"
                />
              </Box>
            </Box>
          </Paper>
        </Grid>

        {/* Gap List */}
        <Grid item xs={12}>
          <Paper sx={{ p: 3 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
              <Typography variant="h6">
                <CompareIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                Identified Gaps
              </Typography>
              <Box sx={{ display: 'flex', gap: 2 }}>
                <FormControl size="small" sx={{ minWidth: 120 }}>
                  <InputLabel>Severity</InputLabel>
                  <Select
                    value={filterSeverity}
                    onChange={(e) => setFilterSeverity(e.target.value)}
                    label="Severity"
                  >
                    <MenuItem value="all">All</MenuItem>
                    <MenuItem value="critical">Critical</MenuItem>
                    <MenuItem value="high">High</MenuItem>
                    <MenuItem value="medium">Medium</MenuItem>
                    <MenuItem value="low">Low</MenuItem>
                  </Select>
                </FormControl>
                <FormControl size="small" sx={{ minWidth: 120 }}>
                  <InputLabel>Status</InputLabel>
                  <Select
                    value={filterStatus}
                    onChange={(e) => setFilterStatus(e.target.value)}
                    label="Status"
                  >
                    <MenuItem value="all">All</MenuItem>
                    <MenuItem value="open">Open</MenuItem>
                    <MenuItem value="in_progress">In Progress</MenuItem>
                    <MenuItem value="remediated">Remediated</MenuItem>
                    <MenuItem value="accepted">Accepted</MenuItem>
                  </Select>
                </FormControl>
              </Box>
            </Box>

            {filteredGaps.length === 0 ? (
              <Alert severity="info">No gaps found matching the selected filters.</Alert>
            ) : (
              <List>
                {filteredGaps.map((gap) => (
                  <Accordion key={gap.id} sx={{ mb: 1 }}>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, width: '100%' }}>
                        {getStatusIcon(gap.status)}
                        <Box sx={{ flex: 1 }}>
                          <Typography variant="subtitle2">
                            {gap.controlId} - {gap.controlName}
                          </Typography>
                          <Typography variant="caption" color="textSecondary">
                            {gap.frameworkName} • {gap.gapDescription.substring(0, 60)}...
                          </Typography>
                        </Box>
                        <Chip
                          size="small"
                          label={gap.severity}
                          sx={{
                            backgroundColor: getSeverityColor(gap.severity),
                            color: 'white',
                            textTransform: 'capitalize'
                          }}
                        />
                        {gap.status === 'in_progress' && (
                          <Box sx={{ width: 100, mr: 2 }}>
                            <LinearProgress
                              variant="determinate"
                              value={gap.progress}
                              size="small"
                            />
                          </Box>
                        )}
                      </Box>
                    </AccordionSummary>
                    <AccordionDetails>
                      <Grid container spacing={2}>
                        <Grid item xs={12} md={6}>
                          <Typography variant="subtitle2" gutterBottom>
                            Current State
                          </Typography>
                          <Typography variant="body2" color="textSecondary" paragraph>
                            {gap.currentState}
                          </Typography>
                        </Grid>
                        <Grid item xs={12} md={6}>
                          <Typography variant="subtitle2" gutterBottom>
                            Desired State
                          </Typography>
                          <Typography variant="body2" color="textSecondary" paragraph>
                            {gap.desiredState}
                          </Typography>
                        </Grid>
                        <Grid item xs={12}>
                          <Divider sx={{ my: 1 }} />
                          <Typography variant="subtitle2" gutterBottom>
                            Impact
                          </Typography>
                          <Typography variant="body2" color="error" paragraph>
                            {gap.impact}
                          </Typography>
                        </Grid>
                        <Grid item xs={12} md={4}>
                          <Typography variant="subtitle2">Effort: {gap.effort}</Typography>
                        </Grid>
                        <Grid item xs={12} md={4}>
                          <Typography variant="subtitle2">Cost: {gap.cost}</Typography>
                        </Grid>
                        <Grid item xs={12} md={4}>
                          <Typography variant="subtitle2">Timeframe: {gap.timeframe}</Typography>
                        </Grid>
                        <Grid item xs={12}>
                          <Box sx={{ display: 'flex', gap: 1, justifyContent: 'flex-end' }}>
                            <Button
                              size="small"
                              variant="outlined"
                              onClick={() => handleViewDetails(gap)}
                            >
                              View Details
                            </Button>
                            {gap.status === 'open' && (
                              <Button size="small" variant="contained">
                                Start Remediation
                              </Button>
                            )}
                          </Box>
                        </Grid>
                      </Grid>
                    </AccordionDetails>
                  </Accordion>
                ))}
              </List>
            )}
          </Paper>
        </Grid>
      </Grid>

      {/* Gap Details Dialog */}
      <Dialog open={detailsOpen} onClose={handleCloseDetails} maxWidth="md" fullWidth>
        {selectedGap && (
          <>
            <DialogTitle>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                {getStatusIcon(selectedGap.status)}
                Gap Details: {selectedGap.controlId}
              </Box>
            </DialogTitle>
            <DialogContent>
              <Typography variant="h6" gutterBottom>
                {selectedGap.controlName}
              </Typography>
              
              <Box sx={{ mb: 3 }}>
                <Typography variant="subtitle2" gutterBottom>
                  Gap Description
                </Typography>
                <Typography variant="body1" paragraph>
                  {selectedGap.gapDescription}
                </Typography>
              </Box>

              <Stepper orientation="vertical" activeStep={selectedGap.status === 'remediated' ? 4 : 
                selectedGap.status === 'in_progress' ? 2 : 0}>
                <Step>
                  <StepLabel>Gap Identified</StepLabel>
                  <StepContent>
                    <Typography variant="body2">
                      Created: {new Date(selectedGap.createdAt).toLocaleDateString()}
                    </Typography>
                  </StepContent>
                </Step>
                <Step>
                  <StepLabel>Assessment</StepLabel>
                  <StepContent>
                    <Typography variant="body2">
                      Severity: {selectedGap.severity}
                    </Typography>
                  </StepContent>
                </Step>
                <Step>
                  <StepLabel>Remediation In Progress</StepLabel>
                  <StepContent>
                    <LinearProgress variant="determinate" value={selectedGap.progress} sx={{ my: 1 }} />
                  </StepContent>
                </Step>
                <Step>
                  <StepLabel>Verification</StepLabel>
                </Step>
                <Step>
                  <StepLabel>Closed</StepLabel>
                </Step>
              </Stepper>
            </DialogContent>
            <DialogActions>
              <Button onClick={handleCloseDetails}>Close</Button>
              {selectedGap.status === 'open' && (
                <Button variant="contained" startIcon={<TrendingUpIcon />}>
                  Start Remediation
                </Button>
              )}
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
};

export default GapAnalysis;
