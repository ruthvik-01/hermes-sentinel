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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Badge
} from '@mui/material';
import {
  Cloud as CloudIcon,
  Security as SecurityIcon,
  Refresh as RefreshIcon,
  FilterList as FilterIcon,
  CheckCircle as CheckCircleIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  CloudUpload as UploadIcon,
  Storage as StorageIcon
} from '@mui/icons-material';
import { cloudApi } from '../../services/cloudApi';
import SecurityFindingCard from './SecurityFindingCard';
import { useTheme } from '@mui/material/styles';

interface CloudSecurityStats {
  totalResources: number;
  compliantResources: number;
  nonCompliantResources: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
}

interface CloudProvider {
  id: string;
  name: string;
  status: 'connected' | 'disconnected' | 'error';
  lastScan: string;
  resourceCount: number;
}

const CloudDashboard: React.FC = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(false);
  const [selectedProvider, setSelectedProvider] = useState<string>('all');
  const [stats, setStats] = useState<CloudSecurityStats>({
    totalResources: 0,
    compliantResources: 0,
    nonCompliantResources: 0,
    criticalFindings: 0,
    highFindings: 0,
    mediumFindings: 0,
    lowFindings: 0
  });
  const [providers, setProviders] = useState<CloudProvider[]>([]);
  const [recentFindings, setRecentFindings] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchDashboardData();
  }, [selectedProvider]);

  const fetchDashboardData = async () => {
    setLoading(true);
    try {
      const [statsData, providersData, findingsData] = await Promise.all([
        cloudApi.getSecurityStats(selectedProvider),
        cloudApi.getCloudProviders(),
        cloudApi.getRecentFindings(selectedProvider)
      ]);
      setStats(statsData);
      setProviders(providersData);
      setRecentFindings(findingsData.slice(0, 5));
      setError(null);
    } catch (err) {
      setError('Failed to load cloud security data');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = () => {
    fetchDashboardData();
  };

  const getCompliancePercentage = () => {
    if (stats.totalResources === 0) return 0;
    return Math.round((stats.compliantResources / stats.totalResources) * 100);
  };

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

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h4" component="h1" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <CloudIcon color="primary" />
          Cloud Security Dashboard
        </Typography>
        <Box sx={{ display: 'flex', gap: 2 }}>
          <FormControl variant="outlined" size="small" sx={{ minWidth: 150 }}>
            <InputLabel>Cloud Provider</InputLabel>
            <Select
              value={selectedProvider}
              onChange={(e) => setSelectedProvider(e.target.value)}
              label="Cloud Provider"
            >
              <MenuItem value="all">All Providers</MenuItem>
              <MenuItem value="aws">AWS</MenuItem>
              <MenuItem value="azure">Azure</MenuItem>
              <MenuItem value="gcp">GCP</MenuItem>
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

      <Grid container spacing={3}>
        {/* Compliance Overview Card */}
        <Grid item xs={12} md={6} lg={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Compliance Score
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <Typography variant="h3" component="div">
                  {getCompliancePercentage()}%
                </Typography>
                {getCompliancePercentage() >= 90 ? (
                  <CheckCircleIcon color="success" />
                ) : getCompliancePercentage() >= 70 ? (
                  <WarningIcon color="warning" />
                ) : (
                  <ErrorIcon color="error" />
                )}
              </Box>
              <LinearProgress
                variant="determinate"
                value={getCompliancePercentage()}
                sx={{ mt: 2, height: 8, borderRadius: 4 }}
                color={getCompliancePercentage() >= 90 ? 'success' : getCompliancePercentage() >= 70 ? 'warning' : 'error'}
              />
              <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
                {stats.compliantResources} / {stats.totalResources} resources compliant
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Critical Findings Card */}
        <Grid item xs={12} md={6} lg={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Critical Findings
              </Typography>
              <Typography variant="h3" component="div" color="error">
                {stats.criticalFindings}
              </Typography>
              <Box sx={{ mt: 2, display: 'flex', gap: 1 }}>
                <Chip size="small" label={`${stats.highFindings} High`} color="error" variant="outlined" />
                <Chip size="small" label={`${stats.mediumFindings} Medium`} color="warning" variant="outlined" />
                <Chip size="small" label={`${stats.lowFindings} Low`} color="success" variant="outlined" />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Total Resources Card */}
        <Grid item xs={12} md={6} lg={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Total Resources
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <StorageIcon color="primary" sx={{ fontSize: 40 }} />
                <Typography variant="h3" component="div">
                  {stats.totalResources.toLocaleString()}
                </Typography>
              </Box>
              <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
                Across {providers.length} cloud providers
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Cloud Providers Status */}
        <Grid item xs={12} md={6} lg={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Connected Providers
              </Typography>
              <Typography variant="h3" component="div">
                {providers.filter(p => p.status === 'connected').length} / {providers.length}
              </Typography>
              <Box sx={{ mt: 2 }}>
                {providers.map((provider) => (
                  <Chip
                    key={provider.id}
                    size="small"
                    label={provider.name}
                    color={provider.status === 'connected' ? 'success' : 'error'}
                    sx={{ mr: 0.5, mb: 0.5 }}
                  />
                ))}
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Findings Section */}
        <Grid item xs={12}>
          <Paper sx={{ p: 2 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Typography variant="h6">
                <SecurityIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                Recent Security Findings
              </Typography>
              <Button
                variant="outlined"
                size="small"
                startIcon={<FilterIcon />}
                onClick={() => {/* Open filters */}}
              >
                Filter
              </Button>
            </Box>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Severity</TableCell>
                  <TableCell>Title</TableCell>
                  <TableCell>Resource</TableCell>
                  <TableCell>Provider</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Discovered</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {recentFindings.map((finding, index) => (
                  <TableRow key={index} hover>
                    <TableCell>
                      <Chip
                        size="small"
                        label={finding.severity}
                        sx={{
                          backgroundColor: getSeverityColor(finding.severity),
                          color: 'white',
                          textTransform: 'capitalize'
                        }}
                      />
                    </TableCell>
                    <TableCell>{finding.title}</TableCell>
                    <TableCell>{finding.resourceId}</TableCell>
                    <TableCell>{finding.provider}</TableCell>
                    <TableCell>
                      <Badge
                        color={finding.status === 'open' ? 'error' : 'success'}
                        variant="dot"
                        sx={{ mr: 1 }}
                      />
                      {finding.status}
                    </TableCell>
                    <TableCell>{new Date(finding.discoveredAt).toLocaleDateString()}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Paper>
        </Grid>

        {/* Security Finding Cards Grid */}
        <Grid item xs={12}>
          <Typography variant="h6" sx={{ mb: 2 }}>
            Critical Findings Detail
          </Typography>
          <Grid container spacing={2}>
            {recentFindings
              .filter(f => f.severity === 'critical' || f.severity === 'high')
              .slice(0, 6)
              .map((finding, index) => (
                <Grid item xs={12} md={6} lg={4} key={finding.id || index}>
                  <SecurityFindingCard finding={finding} />
                </Grid>
              ))}
          </Grid>
        </Grid>
      </Grid>
    </Box>
  );
};

export default CloudDashboard;
