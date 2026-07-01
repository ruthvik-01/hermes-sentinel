"""Metrics and monitoring for production observability."""

from typing import Dict, Any, Optional, Callable
from functools import wraps
from datetime import datetime, timedelta
import time
import threading


class Counter:
    """Thread-safe counter metric."""
    
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self._value = 0
        self._lock = threading.Lock()
    
    def inc(self, amount: int = 1):
        """Increment counter."""
        with self._lock:
            self._value += amount
    
    def get(self) -> int:
        """Get current value."""
        with self._lock:
            return self._value
    
    def reset(self):
        """Reset counter."""
        with self._lock:
            self._value = 0


class Gauge:
    """Thread-safe gauge metric."""
    
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self._value = 0.0
        self._lock = threading.Lock()
    
    def set(self, value: float):
        """Set gauge value."""
        with self._lock:
            self._value = value
    
    def inc(self, amount: float = 1.0):
        """Increment gauge."""
        with self._lock:
            self._value += amount
    
    def dec(self, amount: float = 1.0):
        """Decrement gauge."""
        with self._lock:
            self._value -= amount
    
    def get(self) -> float:
        """Get current value."""
        with self._lock:
            return self._value


class Histogram:
    """Histogram metric for tracking distributions."""
    
    def __init__(
        self,
        name: str,
        description: str = "",
        buckets: Optional[list] = None
    ):
        self.name = name
        self.description = description
        self.buckets = buckets or [0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0, float("inf")]
        self._values = []
        self._sum = 0.0
        self._count = 0
        self._lock = threading.Lock()
    
    def observe(self, value: float):
        """Observe a value."""
        with self._lock:
            self._values.append(value)
            self._sum += value
            self._count += 1
    
    def get_buckets(self) -> Dict[float, int]:
        """Get bucket counts."""
        with self._lock:
            buckets = {b: 0 for b in self.buckets}
            for value in self._values:
                for bucket in sorted(self.buckets):
                    if value <= bucket:
                        buckets[bucket] += 1
                        break
            return buckets
    
    def get_sum(self) -> float:
        """Get sum of all observed values."""
        with self._lock:
            return self._sum
    
    def get_count(self) -> int:
        """Get count of all observations."""
        with self._lock:
            return self._count


class PrometheusMetrics:
    """Prometheus-style metrics collector."""
    
    def __init__(self, prefix: str = "hermes"):
        self.prefix = prefix
        self._counters: Dict[str, Counter] = {}
        self._gauges: Dict[str, Gauge] = {}
        self._histograms: Dict[str, Histogram] = {}
    
    def counter(self, name: str, description: str = "") -> Counter:
        """Get or create counter."""
        full_name = f"{self.prefix}_{name}"
        if full_name not in self._counters:
            self._counters[full_name] = Counter(full_name, description)
        return self._counters[full_name]
    
    def gauge(self, name: str, description: str = "") -> Gauge:
        """Get or create gauge."""
        full_name = f"{self.prefix}_{name}"
        if full_name not in self._gauges:
            self._gauges[full_name] = Gauge(full_name, description)
        return self._gauges[full_name]
    
    def histogram(self, name: str, description: str = "") -> Histogram:
        """Get or create histogram."""
        full_name = f"{self.prefix}_{name}"
        if full_name not in self._histograms:
            self._histograms[full_name] = Histogram(full_name, description)
        return self._histograms[full_name]
    
    def generate_prometheus_format(self) -> str:
        """Generate Prometheus exposition format."""
        lines = []
        
        # Counters
        for name, counter in self._counters.items():
            lines.append(f"# HELP {name} {counter.description}")
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name} {counter.get()}")
        
        # Gauges
        for name, gauge in self._gauges.items():
            lines.append(f"# HELP {name} {gauge.description}")
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name} {gauge.get()}")
        
        # Histograms
        for name, histogram in self._histograms.items():
            lines.append(f"# HELP {name} {histogram.description}")
            lines.append(f"# TYPE {name} histogram")
            
            buckets = histogram.get_buckets()
            for bucket, count in sorted(buckets.items()):
                bucket_label = f"le=\"{bucket}\"" if bucket != float("inf") else "le=\"+Inf\""
                lines.append(f"{name}_bucket{{{bucket_label}}} {count}")
            
            lines.append(f"{name}_sum {histogram.get_sum()}")
            lines.append(f"{name}_count {histogram.get_count()}")
        
        return "\n".join(lines)


class MetricsMiddleware:
    """FastAPI middleware for collecting request metrics."""
    
    def __init__(self, metrics: PrometheusMetrics):
        self.metrics = metrics
        
        # Initialize common metrics
        self.request_count = metrics.counter(
            "http_requests_total",
            "Total HTTP requests"
        )
        self.request_duration = metrics.histogram(
            "http_request_duration_seconds",
            "HTTP request duration"
        )
        self.active_requests = metrics.gauge(
            "http_requests_active",
            "Active HTTP requests"
        )
        self.error_count = metrics.counter(
            "http_errors_total",
            "Total HTTP errors"
        )
    
    async def __call__(self, request, call_next):
        """Process request with metrics collection."""
        start_time = time.time()
        
        # Track active requests
        self.active_requests.inc()
        
        try:
            response = await call_next(request)
            
            duration = time.time() - start_time
            
            # Record metrics
            self.request_count.inc()
            self.request_duration.observe(duration)
            
            # Error tracking
            if response.status_code >= 400:
                self.error_count.inc()
            
            # Add metrics headers
            response.headers["X-Request-Duration"] = str(duration)
            
            return response
            
        finally:
            self.active_requests.dec()
    
    def time_function(self, name: str):
        """Decorator to time function execution."""
        histogram = self.metrics.histogram(
            f"{name}_duration_seconds",
            f"Duration of {name}"
        )
        counter = self.metrics.counter(
            f"{name}_total",
            f"Total calls to {name}"
        )
        
        def decorator(func: Callable) -> Callable:
            @wraps(func)
            async def async_wrapper(*args, **kwargs):
                counter.inc()
                start = time.time()
                try:
                    return await func(*args, **kwargs)
                finally:
                    histogram.observe(time.time() - start)
            
            @wraps(func)
            def sync_wrapper(*args, **kwargs):
                counter.inc()
                start = time.time()
                try:
                    return func(*args, **kwargs)
                finally:
                    histogram.observe(time.time() - start)
            
            return async_wrapper if func_is_async(func) else sync_wrapper
        
        return decorator


def func_is_async(func: Callable) -> bool:
    """Check if function is async."""
    import asyncio
    return asyncio.iscoroutinefunction(func)


# Global metrics instance
_metrics: Optional[PrometheusMetrics] = None


def init_metrics(prefix: str = "hermes") -> PrometheusMetrics:
    """Initialize global metrics."""
    global _metrics
    _metrics = PrometheusMetrics(prefix)
    return _metrics


def get_metrics() -> PrometheusMetrics:
    """Get global metrics instance."""
    if _metrics is None:
        raise RuntimeError("Metrics not initialized. Call init_metrics() first.")
    return _metrics