"""Error tracking and alerting integration."""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass
from datetime import datetime
import traceback
import json
import hashlib


@dataclass
class ErrorEvent:
    """Structured error event for tracking."""
    title: str
    exception_type: str
    message: str
    stacktrace: str
    timestamp: datetime
    level: str
    fingerprint: str
    user_id: Optional[str] = None
    request_id: Optional[str] = None
    url: Optional[str] = None
    method: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None
    
    @classmethod
    def from_exception(
        cls,
        exc: Exception,
        level: str = "error",
        **kwargs
    ) -> "ErrorEvent":
        """Create ErrorEvent from exception."""
        exc_type = type(exc).__name__
        exc_message = str(exc)
        stacktrace = traceback.format_exc()
        
        # Generate fingerprint from exception type + message
        fingerprint_data = f"{exc_type}:{exc_message}"
        fingerprint = hashlib.sha256(fingerprint_data.encode()).hexdigest()[:16]
        
        return cls(
            title=f"{exc_type}: {exc_message[:50]}",
            exception_type=exc_type,
            message=exc_message,
            stacktrace=stacktrace,
            timestamp=datetime.utcnow(),
            level=level,
            fingerprint=fingerprint,
            extra=kwargs
        )


class AlertRule:
    """Rule for triggering alerts."""
    
    def __init__(
        self,
        name: str,
        condition: callable,
        channels: List[str],
        cooldown_minutes: int = 60
    ):
        self.name = name
        self.condition = condition
        self.channels = channels
        self.cooldown_minutes = cooldown_minutes
        self._last_triggered: Optional[datetime] = None
        self._trigger_count = 0
    
    def should_trigger(self, event: ErrorEvent) -> bool:
        """Check if rule should trigger."""
        # Check cooldown
        if self._last_triggered:
            cooldown = datetime.utcnow() - self._last_triggered
            if cooldown.total_seconds() < (self.cooldown_minutes * 60):
                return False
        
        # Check condition
        return self.condition(event)
    
    def mark_triggered(self):
        """Mark rule as triggered."""
        self._last_triggered = datetime.utcnow()
        self._trigger_count += 1


class ErrorTracker:
    """
    Error tracking and alerting system.
    
    Integrates with external services like Sentry, or provides
    local error storage and basic alerting.
    """
    
    def __init__(
        self,
        environment: str = "production",
        sentry_dsn: Optional[str] = None,
        webhook_url: Optional[str] = None
    ):
        self.environment = environment
        self.sentry_dsn = sentry_dsn
        self.webhook_url = webhook_url
        self._errors: List[ErrorEvent] = []
        self._error_counts: Dict[str, int] = {}
        self._alert_rules: List[AlertRule] = []
        
        # Initialize Sentry if DSN provided
        if sentry_dsn:
            self._init_sentry()
    
    def _init_sentry(self):
        """Initialize Sentry SDK."""
        try:
            import sentry_sdk
            from sentry_sdk.integrations.asyncio import AsyncioIntegration
            
            sentry_sdk.init(
                dsn=self.sentry_dsn,
                environment=self.environment,
                integrations=[AsyncioIntegration()],
            )
        except ImportError:
            print("Sentry SDK not installed. Install with: pip install sentry-sdk")
        except Exception as e:
            print(f"Failed to initialize Sentry: {e}")
    
    def add_alert_rule(self, rule: AlertRule):
        """Add an alert rule."""
        self._alert_rules.append(rule)
    
    def track(
        self,
        exception: Exception,
        level: str = "error",
        user_id: Optional[str] = None,
        request_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None
    ) -> ErrorEvent:
        """
        Track an error.
        
        Args:
            exception: The exception to track
            level: Error level (error, warning, info)
            user_id: User affected by error
            request_id: Request correlation ID
            extra: Additional context
        
        Returns:
            ErrorEvent that was tracked
        """
        event = ErrorEvent.from_exception(
            exception,
            level=level,
            user_id=user_id,
            request_id=request_id,
            **(extra or {})
        )
        
        # Store locally
        self._errors.append(event)
        
        # Update fingerprint counts
        self._error_counts[event.fingerprint] = self._error_counts.get(event.fingerprint, 0) + 1
        
        # Limit stored errors
        if len(self._errors) > 1000:
            self._errors = self._errors[-1000:]
        
        # Send to Sentry if configured
        if self.sentry_dsn:
            self._send_to_sentry(event)
        
        # Check alert rules
        self._check_alerts(event)
        
        return event
    
    def _send_to_sentry(self, event: ErrorEvent):
        """Send event to Sentry."""
        try:
            import sentry_sdk
            
            with sentry_sdk.push_scope() as scope:
                if event.user_id:
                    scope.set_user({"id": event.user_id})
                if event.request_id:
                    scope.set_tag("request_id", event.request_id)
                if event.extra:
                    scope.set_context("extra", event.extra)
                
                sentry_sdk.capture_message(event.message, level=event.level)
        except Exception:
            pass  # Silent fail for Sentry errors
    
    def _check_alerts(self, event: ErrorEvent):
        """Check and trigger alert rules."""
        for rule in self._alert_rules:
            if rule.should_trigger(event):
                self._trigger_alert(rule, event)
    
    def _trigger_alert(self, rule: AlertRule, event: ErrorEvent):
        """Trigger an alert through configured channels."""
        for channel in rule.channels:
            if channel == "webhook":
                self._send_webhook_alert(event)
            elif channel == "log":
                self._log_alert(event)
        
        rule.mark_triggered()
    
    def _send_webhook_alert(self, event: ErrorEvent):
        """Send alert to webhook."""
        if not self.webhook_url:
            return
        
        import asyncio
        
        payload = {
            "text": f"🚨 Error Alert: {event.title}",
            "event": {
                "type": event.exception_type,
                "message": event.message,
                "fingerprint": event.fingerprint,
                "timestamp": event.timestamp.isoformat(),
                "count": self._error_counts.get(event.fingerprint, 1)
            }
        }
        
        async def send():
            try:
                import aiohttp
                async with aiohttp.ClientSession() as session:
                    async with session.post(
                        self.webhook_url,
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ):
                        pass
            except Exception:
                pass  # Silent fail
        
        # Fire and forget
        asyncio.create_task(send())
    
    def _log_alert(self, event: ErrorEvent):
        """Log alert to console."""
        print(f"[ALERT] {event.level.upper()}: {event.title}")
        print(f"  Fingerprint: {event.fingerprint}")
        print(f"  Occurrences: {self._error_counts.get(event.fingerprint, 1)}")
        print(f"  Timestamp: {event.timestamp.isoformat()}")
    
    def get_stats(self, hours: int = 24) -> Dict[str, Any]:
        """Get error statistics."""
        cutoff = datetime.utcnow() - __import__('datetime').timedelta(hours=hours)
        
        recent_errors = [e for e in self._errors if e.timestamp >= cutoff]
        
        by_type: Dict[str, int] = {}
        by_level: Dict[str, int] = {}
        fingerprints = {}
        
        for error in recent_errors:
            by_type[error.exception_type] = by_type.get(error.exception_type, 0) + 1
            by_level[error.level] = by_level.get(error.level, 0) + 1
            fingerprints[error.fingerprint] = error.message
        
        return {
            "total": len(recent_errors),
            "unique_fingerprints": len(fingerprints),
            "by_type": by_type,
            "by_level": by_level,
            "top_errors": sorted(
                fingerprints.items(),
                key=lambda x: self._error_counts.get(x[0], 0),
                reverse=True
            )[:5]
        }
    
    def get_errors(
        self,
        fingerprint: Optional[str] = None,
        level: Optional[str] = None,
        limit: int = 100
    ) -> List[ErrorEvent]:
        """Get filtered errors."""
        errors = self._errors
        
        if fingerprint:
            errors = [e for e in errors if e.fingerprint == fingerprint]
        
        if level:
            errors = [e for e in errors if e.level == level]
        
        return errors[-limit:]


# Global error tracker
_error_tracker: Optional[ErrorTracker] = None


def init_error_tracking(
    environment: str = "production",
    sentry_dsn: Optional[str] = None,
    webhook_url: Optional[str] = None
) -> ErrorTracker:
    """Initialize global error tracker."""
    global _error_tracker
    _error_tracker = ErrorTracker(environment, sentry_dsn, webhook_url)
    return _error_tracker


def get_error_tracker() -> ErrorTracker:
    """Get global error tracker."""
    if _error_tracker is None:
        raise RuntimeError("Error tracking not initialized. Call init_error_tracking() first.")
    return _error_tracker


def track_error(
    exception: Exception,
    level: str = "error",
    **kwargs
) -> ErrorEvent:
    """Track an error using global tracker."""
    return get_error_tracker().track(exception, level, **kwargs)