import React, { useState } from 'react';
import {
  Card,
  CardContent,
  Typography,
  Box,
  Chip,
  IconButton,
  Collapse,
  Button,
  Divider,
  List,
  ListItem,
  ListItemText,
  Tooltip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions
} from '@mui/material';
import {
  ExpandMore as ExpandMoreIcon,
  ExpandLess as ExpandLessIcon,
  BugReport as BugReportIcon,
  CheckCircle as CheckCircleIcon,
  ErrorOutline as ErrorIcon,
  Warning as WarningIcon,
  Info as InfoIcon,
  Visibility as ViewIcon,
  Edit as EditIcon,
  Assignment as AssignmentIcon,
  Cloud as CloudIcon,
  Storage as StorageIcon
} from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';

interface SecurityFinding {
  id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'open' | 'in_progress' | 'resolved' | 'suppressed';
  provider: string;
  resourceType: string;
  resourceId: string;
  region: string;
  discoveredAt: string;
  updatedAt: string;
  remediation?: {
    description: string;
    steps: string[];
    automated: boolean;
    estimatedTime: string;
  };
  complianceFrameworks: string[];
  tags: Record<string, string>;
}

interface SecurityFindingCardProps {
  finding: SecurityFinding;
  onStatusChange?: (id: string, status: string) => void;
  onAssign?: (id: string) => void;
}

const SecurityFindingCard: React.FC<SecurityFindingCardProps> = ({
  finding,
  onStatusChange,
  onAssign
}) => {
  const theme = useTheme();
  const [expanded, setExpanded] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);

  const handleExpandClick = () => {
    setExpanded(!expanded);
  };

  const handleViewDetails = () => {
    setDetailsOpen(true);
  };

  const handleCloseDetails = () => {
    setDetailsOpen(false);
  };

  const getSeverityIcon = () => {
    switch (finding.severity) {
      case 'critical':
        return <BugReportIcon sx={{ color: theme.palette.error.dark }} />;
      case 'high':
        return <ErrorIcon sx={{ color: theme.palette.error.main }} />;
      case 'medium':
        return <WarningIcon sx={{ color: theme.palette.warning.main }} />;
      case 'low':
        return <InfoIcon sx={{ color: theme.palette.info.main }} />;
      default:
        return <InfoIcon sx={{ color: theme.palette.grey[500] }} />;
    }
  };

  const getSeverityColor = () => {
    switch (finding.severity) {
      case 'critical':
        return theme.palette.error.dark;
      case 'high':
        return theme.palette.error.main;
      case 'medium':
        return theme.palette.warning.main;
      case 'low':
        return theme.palette.info.main;
      default:
        return theme.palette.grey[500];
    }
  };

  const getStatusColor = () => {
    switch (finding.status) {
      case 'open':
        return 'error';
      case 'in_progress':
        return 'warning';
      case 'resolved':
        return 'success';
      case 'suppressed':
        return 'default';
      default:
        return 'default';
    }
  };

  const getProviderIcon = () => {
    switch (finding.provider.toLowerCase()) {
      case 'aws':
      case 'azure':
      case 'gcp':
        return <CloudIcon fontSize="small" />;
      default:
        return <StorageIcon fontSize="small" />;
    }
  };

  return (
    <>
      <Card
        sx={{
          borderLeft: 4,
          borderLeftColor: getSeverityColor(),
          transition: 'box-shadow 0.2s',
          '&:hover': {
            boxShadow: theme.shadows[4]
          }
        }}
      >
        <CardContent sx={{ pb: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1.5 }}>
            <Box sx={{ mt: 0.5 }}>{getSeverityIcon()}</Box>
            <Box sx={{ flexGrow: 1 }}>
              <Typography variant="subtitle1" fontWeight="medium" gutterBottom>
                {finding.title}
              </Typography>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mb: 1 }}>
                <Chip
                  size="small"
                  label={finding.severity}
                  sx={{
                    backgroundColor: getSeverityColor(),
                    color: 'white',
                    textTransform: 'capitalize',
                    fontWeight: 'medium'
                  }}
                />
                <Chip
                  size="small"
                  label={finding.status}
                  color={getStatusColor()}
                  sx={{ textTransform: 'capitalize' }}
                />
                <Chip
                  size="small"
                  icon={getProviderIcon()}
                  label={finding.provider}
                  variant="outlined"
                />
                <Chip
                  size="small"
                  label={finding.resourceType}
                  variant="outlined"
                />
              </Box>
            </Box>
            <Box>
              <Tooltip title="View Details">
                <IconButton size="small" onClick={handleViewDetails}>
                  <ViewIcon />
                </IconButton>
              </Tooltip>
            </Box>
          </Box>

          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            {finding.description.substring(0, 120)}
            {finding.description.length > 120 && '...'}
          </Typography>

          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mt: 2 }}>
            <Typography variant="caption" color="text.secondary">
              Resource: {finding.resourceId}
            </Typography>
            <Typography variant="caption" color="text.secondary">
              {new Date(finding.discoveredAt).toLocaleDateString()}
            </Typography>
          </Box>

          <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 1 }}>
            <IconButton
              size="small"
              onClick={handleExpandClick}
              sx={{
                transform: expanded ? 'rotate(180deg)' : 'rotate(0deg)',
                transition: 'transform 0.2s'
              }}
            >
              {expanded ? <ExpandLessIcon /> : <ExpandMoreIcon />}
            </IconButton>
          </Box>

          <Collapse in={expanded} timeout="auto" unmountOnExit>
            <Divider sx={{ my: 2 }} />
            
            <Typography variant="subtitle2" gutterBottom>
              Resource Details
            </Typography>
            <Box sx={{ mb: 2 }}>
              <Typography variant="body2">
                <strong>Type:</strong> {finding.resourceType}
              </Typography>
              <Typography variant="body2">
                <strong>ID:</strong> {finding.resourceId}
              </Typography>
              <Typography variant="body2">
                <strong>Region:</strong> {finding.region}
              </Typography>
            </Box>

            {finding.remediation && (
              <>
                <Typography variant="subtitle2" gutterBottom>
                  Remediation
                </Typography>
                <Typography variant="body2" color="text.secondary" paragraph>
                  {finding.remediation.description}
                </Typography>
                <List dense disablePadding>
                  {finding.remediation.steps.map((step, index) => (
                    <ListItem key={index} disablePadding sx={{ py: 0.5 }}>
                      <ListItemText
                        primary={`${index + 1}. ${step}`}
                        primaryTypographyProps={{ variant: 'body2' }}
                      />
                    </ListItem>
                  ))}
                </List>
                {finding.remediation.automated && (
                  <Chip
                    size="small"
                    label="Auto-remediation available"
                    color="success"
                    sx={{ mt: 1 }}
                  />
                )}
              </>
            )}

            <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
              {onStatusChange && (
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<CheckCircleIcon />}
                  onClick={() => onStatusChange(finding.id, 'resolved')}
                >
                  Mark Resolved
                </Button>
              )}
              {onAssign && (
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<AssignmentIcon />}
                  onClick={() => onAssign(finding.id)}
                >
                  Assign
                </Button>
              )}
            </Box>
          </Collapse>
        </CardContent>
      </Card>

      {/* Full Details Dialog */}
      <Dialog open={detailsOpen} onClose={handleCloseDetails} maxWidth="md" fullWidth>
        <DialogTitle>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            {getSeverityIcon()}
            {finding.title}
          </Box>
        </DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mb: 2 }}>
            {finding.complianceFrameworks.map((framework) => (
              <Chip key={framework} size="small" label={framework} variant="outlined" />
            ))}
          </Box>
          
          <Typography variant="body1" paragraph>
            {finding.description}
          </Typography>

          <Divider sx={{ my: 2 }} />

          <Typography variant="h6" gutterBottom>
            Metadata
          </Typography>
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 2 }}>
            <Typography variant="body2">
              <strong>Discovered:</strong> {new Date(finding.discoveredAt).toLocaleString()}
            </Typography>
            <Typography variant="body2">
              <strong>Last Updated:</strong> {new Date(finding.updatedAt).toLocaleString()}
            </Typography>
            <Typography variant="body2">
              <strong>Severity:</strong> {finding.severity}
            </Typography>
            <Typography variant="body2">
              <strong>Status:</strong> {finding.status}
            </Typography>
          </Box>

          {Object.keys(finding.tags).length > 0 && (
            <>
              <Typography variant="h6" gutterBottom sx={{ mt: 2 }}>
                Tags
              </Typography>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                {Object.entries(finding.tags).map(([key, value]) => (
                  <Chip
                    key={key}
                    size="small"
                    label={`${key}: ${value}`}
                    variant="outlined"
                  />
                ))}
              </Box>
            </>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={handleCloseDetails}>Close</Button>
          <Button variant="contained" startIcon={<EditIcon />}>
            Edit Finding
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};

export default SecurityFindingCard;
