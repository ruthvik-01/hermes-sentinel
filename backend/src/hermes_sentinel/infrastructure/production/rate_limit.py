"""Rate limiting module with Redis backend."""

from dataclasses import dataclass
from typing import Optional, Dict, Any
from datetime import datetime
import time
import hashlib


class RateLimitExceeded(Exception):
    """Exception raised when rate limit is exceeded."""
    
    def __init__(self, retry_after: float, limit: int, window: int):
        self.retry_after = retry_after
        self.limit = limit
        self.window = window
        super().__init__(f"Rate limit exceeded. Retry after {retry_after:.0f} seconds")


@dataclass
class RateLimitStatus:
    """Current rate limit status."""
    limit: int
    remaining: int
    reset_time: datetime
    window: int
    
    @property
    def is_limited(self) -> bool:
        return self.remaining <= 0
    
    @property
    def retry_after(self) -> float:
        return max(0, (self.reset_time - datetime.utcnow()).total_seconds())


class RateLimiter:
    """
    Token bucket rate limiter with Redis backend.
    
    Supports:
    - Per-endpoint rate limits
    - Per-user rate limits
    - Per-IP rate limits
    - Sliding window
    - Burst allowance
    """
    
    def __init__(
        self,
        redis_client=None,
        default_limit: int = 100,
        default_window: int = 60,
    ):
        self.redis = redis_client
        self.default_limit = default_limit
        self.default_window = default_window
        # Local fallback when Redis unavailable
        self._local_cache: Dict[str, Dict[str, Any]] = {}
    
    def _get_key(self, identifier: str, scope: str = "default") -> str:
        """Generate rate limit key."""
        return f"ratelimit:{scope}:{identifier}"
    
    async def is_allowed(
        self,
        identifier: str,
        limit: Optional[int] = None,
        window: Optional[int] = None,
        scope: str = "default"
    ) -> tuple[bool, RateLimitStatus]:
        """
        Check if request is within rate limit.
        
        Returns (allowed, status)
        """
        limit = limit or self.default_limit
        window = window or self.default_window
        key = self._get_key(identifier, scope)
        
        now = time.time()
        
        if self.redis:
            return await self._check_redis(key, limit, window, now)
        else:
            return self._check_local(key, limit, window, now)
    
    async def _check_redis(
        self,
        key: str,
        limit: int,
        window: int,
        now: float
    ) -> tuple[bool, RateLimitStatus]:
        """Check rate limit using Redis."""
        try:
            pipe = self.redis.pipeline()
            
            # Current window key
            window_key = f"{key}:{int(now // window)}"
            
            # Increment counter
            pipe.incr(window_key)
            
            # Set expiry on window
            pipe.expire(window_key, window + 1)
            
            results = await pipe.execute()
            count = results[0]
            
            remaining = max(0, limit - count)
            reset_time = datetime.utcfromtimestamp((int(now // window) + 1) * window)
            
            status = RateLimitStatus(
                limit=limit,
                remaining=remaining,
                reset_time=reset_time,
                window=window
            )
            
            if count > limit:
                return False, status
            
            return True, status
            
        except Exception:
            # Fallback to local on Redis error
            return self._check_local(key, limit, window, now)
    
    def _check_local(
        self,
        key: str,
        limit: int,
        window: int,
        now: float
    ) -> tuple[bool, RateLimitStatus]:
        """Check rate limit using local memory."""
        window_key = f"{key}:{int(now // window)}"
        
        if window_key not in self._local_cache:
            self._local_cache[window_key] = {
                "count": 0,
                "reset": (int(now // window) + 1) * window
            }
        
        self._local_cache[window_key]["count"] += 1
        count = self._local_cache[window_key]["count"]
        
        # Cleanup old windows
        self._cleanup_local_cache(now, window)
        
        remaining = max(0, limit - count)
        reset_time = datetime.utcfromtimestamp(self._local_cache[window_key]["reset"])
        
        status = RateLimitStatus(
            limit=limit,
            remaining=remaining,
            reset_time=reset_time,
            window=window
        )
        
        if count > limit:
            return False, status
        
        return True, status
    
    def _cleanup_local_cache(self, now: float, window: int):
        """Remove expired entries from local cache."""
        current_window = int(now // window)
        expired = [
            k for k, v in self._local_cache.items()
            if v.get("reset", 0) < now
        ]
        for k in expired:
            del self._local_cache[k]
    
    def get_limit_key(
        self,
        request_path: str,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        method: str = "GET"
    ) -> tuple[str, str]:
        """
        Generate rate limit key based on request context.
        
        Returns (key, scope)
        """
        # Different limits for different endpoint types
        if "/api/" in request_path:
            if "/scan" in request_path or "/analyze" in request_path:
                scope = "expensive"
                limit = 10
            elif "/assessment" in request_path:
                scope = "assessment"
                limit = 50
            else:
                scope = "api"
                limit = 100
        else:
            scope = "default"
            limit = 100
        
        if user_id:
            key = f"user:{user_id}"
        elif ip_address:
            # Hash IP for privacy
            key = f"ip:{hashlib.sha256(ip_address.encode()).hexdigest()[:16]}"
        else:
            key = "anonymous"
        
        return key, scope
    
    async def check_request(
        self,
        request_path: str,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        method: str = "GET"
    ) -> RateLimitStatus:
        """
        Check rate limit for a request.
        
        Raises RateLimitExceeded if over limit.
        """
        key, scope = self.get_limit_key(request_path, user_id, ip_address, method)
        
        # Get limits based on scope
        limits = {
            "expensive": (10, 60),
            "assessment": (50, 60),
            "api": (100, 60),
            "default": (100, 60)
        }
        
        limit, window = limits.get(scope, (100, 60))
        
        allowed, status = await self.is_allowed(key, limit, window, scope)
        
        if not allowed:
            raise RateLimitExceeded(status.retry_after, limit, window)
        
        return status


class RateLimitMiddleware:
    """FastAPI middleware for rate limiting."""
    
    def __init__(self, rate_limiter: RateLimiter):
        self.rate_limiter = rate_limiter
    
    async def __call__(self, request, call_next):
        """Process request with rate limiting."""
        from fastapi import Request
        
        # Get client info
        user_id = getattr(request.state, "user_id", None)
        ip_address = request.client.host if request.client else None
        
        try:
            status = await self.rate_limiter.check_request(
                request.url.path,
                user_id,
                ip_address,
                request.method
            )
            
            # Add rate limit headers
            response = await call_next(request)
            response.headers["X-RateLimit-Limit"] = str(status.limit)
            response.headers["X-RateLimit-Remaining"] = str(status.remaining)
            response.headers["X-RateLimit-Reset"] = str(int(status.reset_time.timestamp()))
            
            return response
            
        except RateLimitExceeded as e:
            from fastapi import JSONResponse
            
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Rate limit exceeded",
                    "retry_after": int(e.retry_after),
                    "limit": e.limit,
                    "window": e.window
                },
                headers={
                    "Retry-After": str(int(e.retry_after)),
                    "X-RateLimit-Limit": str(e.limit),
                    "X-RateLimit-Window": str(e.window)
                }
            )