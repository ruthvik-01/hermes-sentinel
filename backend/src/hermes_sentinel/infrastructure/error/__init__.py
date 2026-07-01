"""
Production-Ready Error Handler
Enterprise-grade exception handling with structured logging.
"""

from __future__ import annotations

import logging
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional, Type
from uuid import UUID, uuid4


class ErrorSeverity(str, Enum):
    """Severity levels for errors."""
    CRITICAL = "critical"    # System failure, immediate action required
    HIGH = "high"           # Significant impact, urgent
    MEDIUM = "medium"       # Moderate impact, scheduled fix
    LOW = "low"             # Minor issue, backlog
    WARNING = "warning"     # Informational, no action needed


class ErrorCategory(str, Enum):
    """Categories of errors."""
    INFRASTRUCTURE = "infrastructure"  # Database, network, etc.
    SECURITY = "security"               # Auth, authorization
    VALIDATION = "validation"           # Input validation
    BUSINESS_LOGIC = "business_logic"   # Domain logic errors
    INTEGRATION = "integration"         # External service errors
    CONFIGURATION = "configuration"     # Config issues
    UNKNOWN = "unknown"                 # Uncategorized


@dataclass
class ErrorContext:
    """Context for error tracking."""
    error_id: UUID = field(default_factory=uuid4)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    severity: ErrorSeverity = ErrorSeverity.MEDIUM
    category: ErrorCategory = ErrorCategory.UNKNOWN
    operation: str = ""                    # What operation was being performed
    user_id: Optional[str] = None
    assessment_id: Optional[UUID] = None
    team_id: Optional[str] = None
    tool_type: Optional[str] = None
    correlation_id: Optional[str] = None   # Distributed tracing
    
    # Technical details
    exception_type: str = ""
    exception_message: str = ""
    stack_trace: str = ""
    
    # Context
    request_data: Dict[str, Any] = field(default_factory=dict)
    environment: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for logging."""
        return {
            "error_id": str(self.error_id),
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity.value,
            "category": self.category.value,
            "operation": self.operation,
            "user_id": self.user_id,
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "team_id": self.team_id,
            "tool_type": self.tool_type,
            "correlation_id": self.correlation_id,
            "exception_type": self.exception_type,
            "exception_message": self.exception_message,
            "stack_trace": self.stack_trace,
            "request_data": self.request_data,
            "environment": self.environment,
        }


class HermesException(Exception):
    """
    Base exception for Hermes Sentinel.
    
    All exceptions inherit from this to provide consistent
    error handling and context.
    """
    
    def __init__(
        self,
        message: str,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM,
        category: ErrorCategory = ErrorCategory.UNKNOWN,
        operation: str = "",
        **context
    ):
        super().__init__(message)
        self.message = message
        self.context = ErrorContext(
            severity=severity,
            category=category,
            operation=operation,
            exception_type=self.__class__.__name__,
            exception_message=message,
            **context
        )
    
    def log(self, logger: Optional[logging.Logger] = None) -> None:
        """Log this exception with structured context."""
        log = logger or logging.getLogger("hermes_sentinel")
        
        error_dict = self.context.to_dict()
        
        # Log based on severity
        if self.context.severity == ErrorSeverity.CRITICAL:
            log.critical(f"HCRITICAL ERROR: {self.message}", extra={"error": error_dict})
        elif self.context.severity == ErrorSeverity.HIGH:
            log.error(f"ERROR: {self.message}", extra={"error": error_dict})
        elif self.context.severity == ErrorSeverity.MEDIUM:
            log.warning(f"WARNING: {self.message}", extra={"error": error_dict})
        else:
            log.info(f"INFO: {self.message}", extra={"error": error_dict})


class ToolExecutionError(HermesException):
    """Error executing a security tool."""
    
    def __init__(self, tool_type: str, command: str, exit_code: int, stderr: str = ""):
        super().__init__(
            message=f"Tool {tool_type} failed with exit code {exit_code}",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.INFRASTRUCTURE,
            operation=f"tool_execute:{tool_type}",
            tool_type=tool_type,
        )
        self.tool_type = tool_type
        self.command = command
        self.exit_code = exit_code
        self.stderr = stderr


class ValidationError(HermesException):
    """Input validation error."""
    
    def __init__(self, field: str, value: Any, reason: str):
        super().__init__(
            message=f"Validation failed for field '{field}': {reason}",
            severity=ErrorSeverity.LOW,
            category=ErrorCategory.VALIDATION,
            operation="input_validation",
        )
        self.field = field
        self.value = value
        self.reason = reason


class DatabaseError(HermesException):
    """Database operation error."""
    
    def __init__(self, operation: str, table: str, original_error: Optional[Exception] = None):
        super().__init__(
            message=f"Database error in {operation} on {table}",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.INFRASTRUCTURE,
            operation=f"db:{operation}:{table}",
        )
        self.original_error = original_error


class AuthenticationError(HermesException):
    """Authentication/authorization error."""
    
    def __init__(self, reason: str, user_id: Optional[str] = None):
        super().__init__(
            message=f"Authentication failed: {reason}",
            severity=ErrorSeverity.HIGH,
            category=ErrorCategory.SECURITY,
            operation="authentication",
            user_id=user_id,
        )


class AssessmentStateError(HermesException):
    """Invalid assessment state transition."""
    
    def __init__(self, assessment_id: UUID, current_state: str, attempted_action: str):
        super().__init__(
            message=f"Cannot {attempted_action} assessment {assessment_id} in state {current_state}",
            severity=ErrorSeverity.MEDIUM,
            category=ErrorCategory.BUSINESS_LOGIC,
            operation=f"assessment:{attempted_action}",
            assessment_id=assessment_id,
        )


class ConfigurationError(HermesException):
    """Configuration error."""
    
    def __init__(self, config_key: str, reason: str):
        super().__init__(
            message=f"Configuration error for '{config_key}': {reason}",
            severity=ErrorSeverity.CRITICAL,
            category=ErrorCategory.CONFIGURATION,
            operation="configuration_load",
        )
        self.config_key = config_key


# Error handler decorator
def handle_errors(operation: str, *, reraise: bool = True):
    """
    Decorator for consistent error handling.
    
    Usage:
        @handle_errors("assessment_create")
        async def create_assessment(...):
            ...
    """
    def decorator(func):
        async def wrapper(*args, **kwargs):
            try:
                return await func(*args, **kwargs)
            except HermesException:
                # Already handled, just re-raise
                raise
            except Exception as e:
                # Wrap in HermesException
                error = HermesException(
                    message=str(e),
                    severity=ErrorSeverity.HIGH,
                    category=ErrorCategory.UNKNOWN,
                    operation=operation,
                )
                error.context.stack_trace = traceback.format_exc()
                error.log()
                if reraise:
                    raise error
        return wrapper
    return decorator
