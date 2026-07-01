"""
Structured Logging Configuration
Production-grade logging for Hermes Sentinel.
"""

import json
import logging
import sys
from datetime import datetime
from typing import Any, Dict


class StructuredLogFormatter(logging.Formatter):
    """
    JSON structured log formatter for enterprise observability.
    
    Compatible with ELK Stack, Splunk, Datadog, etc.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_data: Dict[str, Any] = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "thread": record.thread,
            "process": record.process,
        }
        
        # Add any extra fields
        if hasattr(record, "error"):
            log_data["error"] = record.__dict__.get("error")
        if hasattr(record, "assessment_id"):
            log_data["assessment_id"] = record.__dict__.get("assessment_id")
        if hasattr(record, "team_id"):
            log_data["team_id"] = record.__dict__.get("team_id")
        if hasattr(record, "correlation_id"):
            log_data["correlation_id"] = record.__dict__.get("correlation_id")
        if hasattr(record, "duration_ms"):
            log_data["duration_ms"] = record.__dict__.get("duration_ms")
        if hasattr(record, "operation"):
            log_data["operation"] = record.__dict__.get("operation")
        if hasattr(record, "user_id"):
            log_data["user_id"] = record.__dict__.get("user_id")
        
        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        
        return json.dumps(log_data)


class HermesLogger:
    """Hermes Sentinel structured logger."""
    
    def __init__(self, name: str = "hermes_sentinel"):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.INFO)
        
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # Console handler with structured format
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(StructuredLogFormatter())
        self.logger.addHandler(console_handler)
        
        # Prevent propagation to root logger
        self.logger.propagate = False
    
    def _log_with_context(
        self,
        level: int,
        message: str,
        operation: str = "",
        assessment_id: str = "",
        team_id: str = "",
        correlation_id: str = "",
        duration_ms: int = 0,
        user_id: str = "",
        extra: Dict = None,
    ):
        """Log with structured context."""
        extra = extra or {}
        
        if operation:
            extra["operation"] = operation
        if assessment_id:
            extra["assessment_id"] = assessment_id
        if team_id:
            extra["team_id"] = team_id
        if correlation_id:
            extra["correlation_id"] = correlation_id
        if duration_ms:
            extra["duration_ms"] = duration_ms
        if user_id:
            extra["user_id"] = user_id
        
        self.logger.log(level, message, extra=extra)
    
    def info(self, message: str, **context):
        self._log_with_context(logging.INFO, message, **context)
    
    def warning(self, message: str, **context):
        self._log_with_context(logging.WARNING, message, **context)
    
    def error(self, message: str, **context):
        self._log_with_context(logging.ERROR, message, **context)
    
    def critical(self, message: str, **context):
        self._log_with_context(logging.CRITICAL, message, **context)
    
    def debug(self, message: str, **context):
        self._log_with_context(logging.DEBUG, message, **context)


# Global logger instance
logger = HermesLogger()
