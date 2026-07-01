"""Health Check module for production monitoring."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any
from datetime import datetime
from enum import Enum
import asyncio
import asyncpg


class HealthStatus(str, Enum):
    """Health status enumeration."""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass
class DependencyHealth:
    """Health status of a specific dependency."""
    name: str
    status: HealthStatus
    response_time_ms: float
    last_check: datetime = field(default_factory=datetime.utcnow)
    error_message: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    @property
    def is_healthy(self) -> bool:
        return self.status == HealthStatus.HEALTHY


@dataclass  
class HealthReport:
    """Complete health report for the application."""
    status: HealthStatus
    timestamp: datetime
    version: str
    uptime_seconds: float
    dependencies: Dict[str, DependencyHealth]
    
    @property
    def is_healthy(self) -> bool:
        """Check if overall health is healthy."""
        if self.status != HealthStatus.HEALTHY:
            return False
        return all(d.is_healthy for d in self.dependencies.values())
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert health report to dictionary."""
        return {
            "status": self.status.value,
            "timestamp": self.timestamp.isoformat(),
            "version": self.version,
            "uptime_seconds": self.uptime_seconds,
            "is_healthy": self.is_healthy,
            "dependencies": {
                name: {
                    "status": dep.status.value,
                    "response_time_ms": dep.response_time_ms,
                    "is_healthy": dep.is_healthy,
                    "error_message": dep.error_message,
                    "last_check": dep.last_check.isoformat(),
                    **dep.metadata
                }
                for name, dep in self.dependencies.items()
            }
        }


class HealthChecker:
    """
    Comprehensive health checker for production monitoring.
    
    Checks:
    - Database connectivity and query performance
    - Redis connectivity
    - External API dependencies
    - Disk space and system resources
    - Custom health checks
    """
    
    def __init__(
        self,
        db_url: str,
        redis_url: Optional[str] = None,
        version: str = "unknown",
    ):
        self.db_url = db_url
        self.redis_url = redis_url
        self.version = version
        self.start_time = datetime.utcnow()
        self.custom_checks: Dict[str, Callable[[], asyncio.Future[DependencyHealth]]] = {}
        
    def add_custom_check(
        self,
        name: str,
        check_func: Callable[[], asyncio.Future[DependencyHealth]]
    ):
        """Add a custom health check."""
        self.custom_checks[name] = check_func
        
    async def check_database(self) -> DependencyHealth:
        """Check database connectivity and performance."""
        start_time = datetime.utcnow()
        try:
            conn = await asyncpg.connect(self.db_url)
            try:
                # Test basic query
                result = await conn.fetchval("SELECT 1")
                
                # Check connection pool status
                pool_stats = await conn.fetchval("SELECT count(*) FROM pg_stat_activity")
                
                elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
                
                # Determine status based on response time
                if elapsed_ms > 1000:
                    status = HealthStatus.DEGRADED
                else:
                    status = HealthStatus.HEALTHY
                    
                return DependencyHealth(
                    name="database",
                    status=status,
                    response_time_ms=elapsed_ms,
                    metadata={
                        "active_connections": pool_stats,
                        "query_result": result
                    }
                )
            finally:
                await conn.close()
                
        except Exception as e:
            elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            return DependencyHealth(
                name="database",
                status=HealthStatus.UNHEALTHY,
                response_time_ms=elapsed_ms,
                error_message=str(e)
            )
    
    async def check_redis(self) -> DependencyHealth:
        """Check Redis connectivity."""
        if not self.redis_url:
            return DependencyHealth(
                name="redis",
                status=HealthStatus.UNKNOWN,
                response_time_ms=0,
                error_message="Redis not configured"
            )
            
        start_time = datetime.utcnow()
        try:
            import redis.asyncio as redis
            
            r = redis.from_url(self.redis_url)
            try:
                await r.ping()
                elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
                
                # Get Redis info
                info = await r.info()
                
                return DependencyHealth(
                    name="redis",
                    status=HealthStatus.HEALTHY,
                    response_time_ms=elapsed_ms,
                    metadata={
                        "redis_version": info.get("redis_version"),
                        "connected_clients": info.get("connected_clients", 0),
                        "used_memory_human": info.get("used_memory_human")
                    }
                )
            finally:
                await r.close()
                
        except ImportError:
            return DependencyHealth(
                name="redis",
                status=HealthStatus.UNKNOWN,
                response_time_ms=0,
                error_message="Redis library not installed"
            )
        except Exception as e:
            elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            return DependencyHealth(
                name="redis",
                status=HealthStatus.UNHEALTHY,
                response_time_ms=elapsed_ms,
                error_message=str(e)
            )
    
    async def check_disk_space(self) -> DependencyHealth:
        """Check available disk space."""
        import shutil
        
        start_time = datetime.utcnow()
        try:
            stat = shutil.disk_usage("/")
            free_gb = stat.free / (1024**3)
            total_gb = stat.total / (1024**3)
            used_percent = (stat.used / stat.total) * 100
            
            elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            # Determine status based on disk usage
            if used_percent > 95:
                status = HealthStatus.UNHEALTHY
                error_message = f"Disk usage critical: {used_percent:.1f}% used"
            elif used_percent > 85:
                status = HealthStatus.DEGRADED
                error_message = f"Disk usage high: {used_percent:.1f}% used"
            else:
                status = HealthStatus.HEALTHY
                error_message = None
            
            return DependencyHealth(
                name="disk",
                status=status,
                response_time_ms=elapsed_ms,
                error_message=error_message,
                metadata={
                    "free_gb": round(free_gb, 2),
                    "total_gb": round(total_gb, 2),
                    "used_percent": round(used_percent, 2)
                }
            )
            
        except Exception as e:
            return DependencyHealth(
                name="disk",
                status=HealthStatus.UNHEALTHY,
                response_time_ms=0,
                error_message=str(e)
            )
    
    async def check_memory(self) -> DependencyHealth:
        """Check system memory."""
        start_time = datetime.utcnow()
        try:
            import psutil
            
            memory = psutil.virtual_memory()
            elapsed_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            # Determine status based on memory usage
            if memory.percent > 95:
                status = HealthStatus.UNHEALTHY
                error_message = f"Memory usage critical: {memory.percent:.1f}%"
            elif memory.percent > 85:
                status = HealthStatus.DEGRADED
                error_message = f"Memory usage high: {memory.percent:.1f}%"
            else:
                status = HealthStatus.HEALTHY
                error_message = None
            
            return DependencyHealth(
                name="memory",
                status=status,
                response_time_ms=elapsed_ms,
                error_message=error_message,
                metadata={
                    "total_gb": round(memory.total / (1024**3), 2),
                    "available_gb": round(memory.available / (1024**3), 2),
                    "percent_used": memory.percent
                }
            )
            
        except ImportError:
            return DependencyHealth(
                name="memory",
                status=HealthStatus.UNKNOWN,
                response_time_ms=0,
                error_message="psutil not installed"
            )
        except Exception as e:
            return DependencyHealth(
                name="memory",
                status=HealthStatus.UNHEALTHY,
                response_time_ms=0,
                error_message=str(e)
            )
    
    async def get_health_report(self) -> HealthReport:
        """Generate complete health report."""
        # Run all checks in parallel
        tasks = [
            self.check_database(),
            self.check_redis(),
            self.check_disk_space(),
            self.check_memory(),
            *[check() for check in self.custom_checks.values()]
        ]
        
        results = await asyncio.gather(*tasks)
        
        # Build dependencies dict
        dependencies = {dep.name: dep for dep in results}
        
        # Determine overall status
        any_unhealthy = any(d.status == HealthStatus.UNHEALTHY for d in results)
        any_degraded = any(d.status == HealthStatus.DEGRADED for d in results)
        
        if any_unhealthy:
            status = HealthStatus.UNHEALTHY
        elif any_degraded:
            status = HealthStatus.DEGRADED
        else:
            status = HealthStatus.HEALTHY
        
        # Calculate uptime
        uptime = (datetime.utcnow() - self.start_time).total_seconds()
        
        return HealthReport(
            status=status,
            timestamp=datetime.utcnow(),
            version=self.version,
            uptime_seconds=uptime,
            dependencies=dependencies
        )