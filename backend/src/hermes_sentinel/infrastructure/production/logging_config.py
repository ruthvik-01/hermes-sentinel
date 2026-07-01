"""Structured logging with correlation IDs."""

import logging
import json
import sys
import uuid
from typing import Any, Dict, Optional
from contextvars import ContextVar
from datetime import datetime

# Correlation ID context variable
correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")


class JSONFormatter(logging.Formatter):
    """JSON log formatter for structured logging."""
    
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "correlation_id": getattr(record, "correlation_id", None) or correlation_id_var.get(""),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        # Add extra fields
        for key, value in record.__dict__.items():
            if key not in ["name", "msg", "args", "levelname", "levelno", "pathname", 
                          "filename", "module", "exc_info", "exc_text", "stack_info",
                          "lineno", "funcName", "created", "msecs", "relativeCreated",
                          "thread", "threadName", "processName", "process", "msg", "args"]:
                log_data[key] = value
        
        # Add exception info
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        
        return json.dumps(log_data, default=str)


class CorrelationIdFilter(logging.Filter):
    """Add correlation ID to log records."""
    
    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id_var.get("")
        return True


def setup_logging(
    level: str = "INFO",
    json_format: bool = True,
    correlation_id: Optional[str] = None
) -> logging.Logger:
    """
    Setup structured logging.
    
    Args:
        level: Log level
        json_format: Use JSON formatting
        correlation_id: Set initial correlation ID
    """
    # Set correlation ID if provided
    if correlation_id:
        correlation_id_var.set(correlation_id)
    
    # Configure root logger
    logger = logging.getLogger()
    logger.setLevel(getattr(logging, level.upper()))
    
    # Clear existing handlers
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
    
    # Console handler
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(logging.DEBUG)
    
    # Add correlation ID filter
    handler.addFilter(CorrelationIdFilter())
    
    if json_format:
        formatter = JSONFormatter()
    else:
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - [%(correlation_id)s] - %(message)s"
        )
    
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    return logger


def get_correlation_id() -> str:
    """Get current correlation ID."""
    return correlation_id_var.get("")


def set_correlation_id(cid: Optional[str] = None) -> str:
    """
    Set correlation ID for current context.
    
    Args:
        cid: Correlation ID (auto-generated if None)
    
    Returns:
        The correlation ID
    """
    if cid is None:
        cid = str(uuid.uuid4())[:8]
    correlation_id_var.set(cid)
    return cid


def generate_correlation_id() -> str:
    """Generate new correlation ID."""
    return str(uuid.uuid4())[:8]


class LoggerMixin:
    """Mixin to add structured logging to classes."""
    
    @property
    def logger(self) -> logging.Logger:
        """Get logger for this class."""
        return logging.getLogger(self.__class__.__module__ + "." + self.__class__.__name__)
    
    def log_info(self, message: str, **extras):
        """Log info message with extras."""
        self._log(logging.INFO, message, extras)
    
    def log_warning(self, message: str, **extras):
        """Log warning message with extras."""
        self._log(logging.WARNING, message, extras)
    
    def log_error(self, message: str, **extras):
        """Log error message with extras."""
        self._log(logging.ERROR, message, extras)
    
    def log_debug(self, message: str, **extras):
        """Log debug message with extras."""
        self._log(logging.DEBUG, message, extras)
    
    def _log(self, level: int, message: str, extras: Dict[str, Any]):
        """Internal log method."""
        extra = {"extra": extras}
        self.logger.log(level, message, extra=extra)


class RequestLogger:
    """Log HTTP requests with timing and correlation."""
    
    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger("hermes.request")
    
    def log_request(
        self,
        method: str,
        path: str,
        status_code: int,
        duration_ms: float,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None
    ):
        """Log HTTP request."""
        log_data = {
            "event": "http_request",
            "method": method,
            "path": path,
            "status_code": status_code,
            "duration_ms": round(duration_ms, 2),
            "correlation_id": get_correlation_id(),
        }
        
        if user_id:
            log_data["user_id"] = user_id
        
        if ip_address:
            log_data["ip_address"] = ip_address
        
        if extra:
            log_data.update(extra)
        
        # Log based on status code
        if status_code >= 500:
            self.logger.error(f"HTTP {status_code} {method} {path}", extra={"extra": log_data})
        elif status_code >= 400:
            self.logger.warning(f"HTTP {status_code} {method} {path}", extra={"extra": log_data})
        else:
            self.logger.info(f"HTTP {status_code} {method} {path}", extra={"extra": log_data})