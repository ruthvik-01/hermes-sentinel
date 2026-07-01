"""Authentication module with JWT and API key support."""

from dataclasses import dataclass
from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta
import jwt
from functools import wraps


@dataclass
class User:
    """Authenticated user."""
    id: str
    email: str
    name: str
    roles: List[str]
    permissions: List[str]
    api_key: Optional[str] = None
    is_active: bool = True
    
    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles
    
    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions or "*" in self.permissions
    
    def has_role(self, role: str) -> bool:
        return role in self.roles


@dataclass
class TokenData:
    """Decoded JWT token data."""
    user_id: str
    email: str
    roles: List[str]
    permissions: List[str]
    expires: datetime
    
    @property
    def is_expired(self) -> bool:
        return datetime.utcnow() > self.expires


class JWTAuth:
    """JWT authentication handler."""
    
    def __init__(
        self,
        secret_key: str,
        algorithm: str = "HS256",
        access_token_expire_minutes: int = 60 * 24 * 8,  # 8 days
    ):
        self.secret_key = secret_key
        self.algorithm = algorithm
        self.access_token_expire_minutes = access_token_expire_minutes
    
    def create_access_token(
        self,
        user: User,
        additional_claims: Optional[Dict[str, Any]] = None
    ) -> str:
        """Create JWT access token for user."""
        expires = datetime.utcnow() + timedelta(minutes=self.access_token_expire_minutes)
        
        payload = {
            "sub": user.id,
            "email": user.email,
            "name": user.name,
            "roles": user.roles,
            "permissions": user.permissions,
            "exp": expires,
            "iat": datetime.utcnow(),
            "type": "access"
        }
        
        if additional_claims:
            payload.update(additional_claims)
        
        return jwt.encode(payload, self.secret_key, algorithm=self.algorithm)
    
    def verify_token(self, token: str) -> Optional[TokenData]:
        """Verify and decode JWT token."""
        try:
            payload = jwt.decode(
                token,
                self.secret_key,
                algorithms=[self.algorithm]
            )
            
            # Check token type
            if payload.get("type") != "access":
                return None
            
            return TokenData(
                user_id=payload["sub"],
                email=payload["email"],
                roles=payload.get("roles", []),
                permissions=payload.get("permissions", []),
                expires=datetime.utcfromtimestamp(payload["exp"])
            )
            
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None
        except Exception:
            return None
    
    def get_current_user(self, token: str) -> Optional[User]:
        """Get current user from token."""
        token_data = self.verify_token(token)
        
        if not token_data or token_data.is_expired:
            return None
        
        return User(
            id=token_data.user_id,
            email=token_data.email,
            name=token_data.email.split("@")[0],  # Simple name extraction
            roles=token_data.roles,
            permissions=token_data.permissions
        )


class APIKeyAuth:
    """API key authentication handler."""
    
    def __init__(self):
        self._valid_keys: Dict[str, User] = {}
    
    def register_key(self, api_key: str, user: User):
        """Register API key for user."""
        self._valid_keys[api_key] = user
        user.api_key = api_key
    
    def revoke_key(self, api_key: str):
        """Revoke API key."""
        if api_key in self._valid_keys:
            del self._valid_keys[api_key]
    
    def authenticate(self, api_key: str) -> Optional[User]:
        """Authenticate by API key."""
        return self._valid_keys.get(api_key)
    
    def is_valid(self, api_key: str) -> bool:
        """Check if API key is valid."""
        return api_key in self._valid_keys


class AuthManager:
    """Combined authentication manager."""
    
    def __init__(
        self,
        jwt_secret: str,
        jwt_algorithm: str = "HS256",
        jwt_expire_minutes: int = 60 * 24 * 8
    ):
        self.jwt = JWTAuth(jwt_secret, jwt_algorithm, jwt_expire_minutes)
        self.api_key = APIKeyAuth()
        self._users: Dict[str, User] = {}
    
    def register_user(self, user: User):
        """Register a user."""
        self._users[user.id] = user
    
    def get_user(self, user_id: str) -> Optional[User]:
        """Get user by ID."""
        return self._users.get(user_id)
    
    def authenticate(
        self,
        token: Optional[str] = None,
        api_key: Optional[str] = None
    ) -> Optional[User]:
        """
        Authenticate by token or API key.
        
        Priority: API key > JWT token
        """
        if api_key:
            return self.api_key.authenticate(api_key)
        
        if token:
            return self.jwt.get_current_user(token)
        
        return None
    
    def require_auth(self, permissions: Optional[List[str]] = None, roles: Optional[List[str]] = None):
        """Decorator/FastAPI dependency for requiring authentication."""
        def check_auth(user: Optional[User]) -> User:
            if not user:
                raise AuthenticationError("Authentication required")
            
            if permissions:
                for permission in permissions:
                    if not user.has_permission(permission):
                        raise AuthorizationError(f"Missing permission: {permission}")
            
            if roles:
                for role in roles:
                    if not user.has_role(role):
                        raise AuthorizationError(f"Missing role: {role}")
            
            return user
        
        return check_auth


class AuthenticationError(Exception):
    """Authentication failed."""
    pass


class AuthorizationError(Exception):
    """Authorization failed."""
    pass


# Global auth instance
_auth_manager: Optional[AuthManager] = None


def init_auth(secret_key: str, **kwargs):
    """Initialize global auth manager."""
    global _auth_manager
    _auth_manager = AuthManager(secret_key, **kwargs)
    return _auth_manager


def get_auth() -> AuthManager:
    """Get global auth manager."""
    if _auth_manager is None:
        raise RuntimeError("Auth not initialized. Call init_auth() first.")
    return _auth_manager


def require_auth(permissions: Optional[List[str]] = None, roles: Optional[List[str]] = None):
    """FastAPI dependency for requiring authentication."""
    from fastapi import Header, HTTPException, status
    from fastapi import Depends
    
    async def dependency(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None)
    ) -> User:
        auth = get_auth()
        
        # Extract token from Authorization header
        token = None
        if authorization and authorization.startswith("Bearer "):
            token = authorization[7:]
        
        # Authenticate
        user = auth.authenticate(token=token, api_key=x_api_key)
        
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"}
            )
        
        # Check permissions
        if permissions:
            for permission in permissions:
                if not user.has_permission(permission):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Missing permission: {permission}"
                    )
        
        # Check roles
        if roles:
            for role in roles:
                if not user.has_role(role):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Missing role: {role}"
                    )
        
        return user
    
    return dependency