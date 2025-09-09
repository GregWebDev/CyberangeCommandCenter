"""
Authentication and Authorization Models

This module defines user models, roles, and authentication structures
for the Cyberange Command Center RBAC system.

Author: Cyberange Command Center
Version: 1.0.0
"""

from enum import Enum
from typing import Dict, List, Optional, Set
from datetime import datetime, timezone, timedelta
from pydantic import BaseModel, Field, field_validator
from logging_config import get_logger

logger = get_logger("auth_models")


class UserRole(str, Enum):
    """User roles in the system."""
    ADMIN = "admin"
    EDITOR = "editor"
    VIEWER = "viewer"


class Permission(str, Enum):
    """System permissions."""
    # Scenario permissions
    CREATE_SCENARIO = "create_scenario"
    READ_SCENARIO = "read_scenario"
    UPDATE_SCENARIO = "update_scenario"
    DELETE_SCENARIO = "delete_scenario"
    
    # Alert permissions
    EMIT_ALERT = "emit_alert"
    READ_ALERT = "read_alert"
    
    # Plugin permissions
    EXECUTE_PLUGIN = "execute_plugin"
    MANAGE_PLUGIN = "manage_plugin"
    
    # System permissions
    MANAGE_USERS = "manage_users"
    VIEW_LOGS = "view_logs"
    SYSTEM_ADMIN = "system_admin"


# Role-based permissions mapping
ROLE_PERMISSIONS: Dict[UserRole, Set[Permission]] = {
    UserRole.ADMIN: {
        Permission.CREATE_SCENARIO,
        Permission.READ_SCENARIO,
        Permission.UPDATE_SCENARIO,
        Permission.DELETE_SCENARIO,
        Permission.EMIT_ALERT,
        Permission.READ_ALERT,
        Permission.EXECUTE_PLUGIN,
        Permission.MANAGE_PLUGIN,
        Permission.MANAGE_USERS,
        Permission.VIEW_LOGS,
        Permission.SYSTEM_ADMIN
    },
    UserRole.EDITOR: {
        Permission.CREATE_SCENARIO,
        Permission.READ_SCENARIO,
        Permission.UPDATE_SCENARIO,
        Permission.EMIT_ALERT,
        Permission.READ_ALERT,
        Permission.EXECUTE_PLUGIN
    },
    UserRole.VIEWER: {
        Permission.READ_SCENARIO,
        Permission.READ_ALERT,
        Permission.EXECUTE_PLUGIN
    }
}


class User(BaseModel):
    """User model with authentication and authorization information."""
    
    user_id: str = Field(..., description="Unique user identifier")
    username: str = Field(..., description="Username for authentication")
    email: str = Field(..., description="User email address")
    role: UserRole = Field(..., description="User role")
    is_active: bool = Field(default=True, description="Whether user account is active")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_login: Optional[datetime] = Field(default=None, description="Last login timestamp")
    permissions: Set[Permission] = Field(default_factory=set, description="Additional permissions")
    
    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        if '@' not in v:
            raise ValueError('Email must contain @ symbol')
        return v.lower()
    
    @field_validator('username')
    @classmethod
    def validate_username(cls, v):
        if not v or len(v.strip()) < 3:
            raise ValueError('Username must be at least 3 characters long')
        return v.strip()
    
    def has_permission(self, permission: Permission) -> bool:
        """Check if user has a specific permission."""
        if not self.is_active:
            return False
        
        # Check role-based permissions
        role_permissions = ROLE_PERMISSIONS.get(self.role, set())
        if permission in role_permissions:
            return True
        
        # Check additional permissions
        return permission in self.permissions
    
    def has_any_permission(self, permissions: List[Permission]) -> bool:
        """Check if user has any of the specified permissions."""
        return any(self.has_permission(perm) for perm in permissions)
    
    def has_all_permissions(self, permissions: List[Permission]) -> bool:
        """Check if user has all of the specified permissions."""
        return all(self.has_permission(perm) for perm in permissions)
    
    def can_access_scenario_author(self, scenario_author: str) -> bool:
        """Check if user can access scenarios by a specific author."""
        # Admins can access all scenarios
        if self.role == UserRole.ADMIN:
            return True
        
        # Users can access their own scenarios
        if scenario_author == self.username or scenario_author == self.email:
            return True
        
        # Editors can access scenarios from any author
        if self.role == UserRole.EDITOR:
            return True
        
        # Viewers can only access their own scenarios
        return False
    
    def get_effective_permissions(self) -> Set[Permission]:
        """Get all effective permissions for the user."""
        if not self.is_active:
            return set()
        
        permissions = ROLE_PERMISSIONS.get(self.role, set()).copy()
        permissions.update(self.permissions)
        return permissions


class UserSession(BaseModel):
    """User session information."""
    
    session_id: str = Field(..., description="Unique session identifier")
    user_id: str = Field(..., description="Associated user ID")
    username: str = Field(..., description="Username")
    role: UserRole = Field(..., description="User role")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field(..., description="Session expiration time")
    is_valid: bool = Field(default=True, description="Whether session is valid")
    
    def is_expired(self) -> bool:
        """Check if session has expired."""
        return datetime.now(timezone.utc) > self.expires_at
    
    def is_active(self) -> bool:
        """Check if session is active and valid."""
        return self.is_valid and not self.is_expired()


class AuthRequest(BaseModel):
    """Authentication request model."""
    
    username: str = Field(..., description="Username")
    password: str = Field(..., description="Password")


class AuthResponse(BaseModel):
    """Authentication response model."""
    
    success: bool = Field(..., description="Whether authentication was successful")
    session_id: Optional[str] = Field(default=None, description="Session ID if successful")
    user: Optional[User] = Field(default=None, description="User information if successful")
    message: str = Field(..., description="Response message")
    expires_at: Optional[datetime] = Field(default=None, description="Session expiration time")


class RBACContext(BaseModel):
    """RBAC context for request processing."""
    
    user: User = Field(..., description="Current user")
    session: UserSession = Field(..., description="Current session")
    required_permissions: List[Permission] = Field(default_factory=list, description="Required permissions")
    scenario_author: Optional[str] = Field(default=None, description="Scenario author for access control")
    
    def has_required_permissions(self) -> bool:
        """Check if user has all required permissions."""
        return self.user.has_all_permissions(self.required_permissions)
    
    def can_access_scenario(self) -> bool:
        """Check if user can access the scenario."""
        if not self.scenario_author:
            return True  # No author restriction
        
        return self.user.can_access_scenario_author(self.scenario_author)


# Sample users for testing
SAMPLE_USERS: Dict[str, User] = {
    "admin": User(
        user_id="admin-001",
        username="admin",
        email="admin@cyberange.com",
        role=UserRole.ADMIN
    ),
    "editor": User(
        user_id="editor-001",
        username="editor",
        email="editor@cyberange.com",
        role=UserRole.EDITOR
    ),
    "viewer": User(
        user_id="viewer-001",
        username="viewer",
        email="viewer@cyberange.com",
        role=UserRole.VIEWER
    ),
    "john_doe": User(
        user_id="user-001",
        username="john_doe",
        email="john.doe@cyberange.com",
        role=UserRole.EDITOR
    ),
    "jane_smith": User(
        user_id="user-002",
        username="jane_smith",
        email="jane.smith@cyberange.com",
        role=UserRole.VIEWER
    )
}


class UserManager:
    """User management and authentication service."""
    
    def __init__(self):
        self.users: Dict[str, User] = SAMPLE_USERS.copy()
        self.sessions: Dict[str, UserSession] = {}
        self.user_by_username: Dict[str, User] = {user.username: user for user in self.users.values()}
        self.user_by_email: Dict[str, User] = {user.email: user for user in self.users.values()}
        # Also store users by their user_id for session lookup
        self.user_by_id: Dict[str, User] = {user.user_id: user for user in self.users.values()}
    
    def authenticate_user(self, username: str, password: str) -> Optional[User]:
        """Authenticate user with username and password."""
        # Simple password validation (in production, use proper hashing)
        if password != "password123":  # Default password for all users
            logger.warning(f"Authentication failed for user: {username}")
            return None
        
        user = self.user_by_username.get(username)
        if not user or not user.is_active:
            logger.warning(f"User not found or inactive: {username}")
            return None
        
        # Update last login
        user.last_login = datetime.now(timezone.utc)
        logger.info(f"User authenticated successfully: {username}")
        return user
    
    def create_session(self, user: User, duration_hours: int = 24) -> UserSession:
        """Create a new user session."""
        import uuid
        
        session_id = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(hours=duration_hours)
        
        session = UserSession(
            session_id=session_id,
            user_id=user.user_id,
            username=user.username,
            role=user.role,
            expires_at=expires_at
        )
        
        self.sessions[session_id] = session
        logger.info(f"Session created for user: {user.username} (ID: {session_id})")
        return session
    
    def get_session(self, session_id: str) -> Optional[UserSession]:
        """Get session by ID."""
        session = self.sessions.get(session_id)
        if session and session.is_active():
            return session
        elif session:
            # Clean up expired session
            del self.sessions[session_id]
        return None
    
    def get_user_by_session(self, session_id: str) -> Optional[User]:
        """Get user by session ID."""
        session = self.get_session(session_id)
        if session:
            return self.user_by_id.get(session.user_id)
        return None
    
    def invalidate_session(self, session_id: str) -> bool:
        """Invalidate a session."""
        if session_id in self.sessions:
            self.sessions[session_id].is_valid = False
            del self.sessions[session_id]
            logger.info(f"Session invalidated: {session_id}")
            return True
        return False
    
    def cleanup_expired_sessions(self):
        """Clean up expired sessions."""
        expired_sessions = [
            session_id for session_id, session in self.sessions.items()
            if session.is_expired()
        ]
        
        for session_id in expired_sessions:
            del self.sessions[session_id]
        
        if expired_sessions:
            logger.info(f"Cleaned up {len(expired_sessions)} expired sessions")


# Global user manager instance
user_manager = UserManager()


# Example usage and testing
if __name__ == "__main__":
    import logging
    from datetime import timedelta
    
    # Set up logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s'
    )
    
    print("=== Authentication Models Demo ===")
    print()
    
    # Test user authentication
    print("🔐 Testing User Authentication:")
    admin_user = user_manager.authenticate_user("admin", "password123")
    if admin_user:
        print(f"✅ Admin authenticated: {admin_user.username} ({admin_user.role})")
    else:
        print("❌ Admin authentication failed")
    
    # Test session creation
    print(f"\n🎫 Testing Session Creation:")
    if admin_user:
        session = user_manager.create_session(admin_user, duration_hours=1)
        print(f"✅ Session created: {session.session_id}")
        print(f"   Expires at: {session.expires_at}")
        
        # Test session retrieval
        retrieved_session = user_manager.get_session(session.session_id)
        if retrieved_session:
            print(f"✅ Session retrieved: {retrieved_session.username}")
        else:
            print("❌ Session retrieval failed")
    
    # Test permissions
    print(f"\n🔑 Testing Permissions:")
    for username in ["admin", "editor", "viewer"]:
        user = user_manager.authenticate_user(username, "password123")
        if user:
            permissions = user.get_effective_permissions()
            print(f"  {username} ({user.role}): {len(permissions)} permissions")
            print(f"    Can emit alerts: {user.has_permission(Permission.EMIT_ALERT)}")
            print(f"    Can manage users: {user.has_permission(Permission.MANAGE_USERS)}")
    
    # Test scenario access control
    print(f"\n📋 Testing Scenario Access Control:")
    test_authors = ["admin", "editor", "john_doe", "jane_smith"]
    
    for username in ["admin", "editor", "viewer"]:
        user = user_manager.authenticate_user(username, "password123")
        if user:
            print(f"  {username} ({user.role}):")
            for author in test_authors:
                can_access = user.can_access_scenario_author(author)
                print(f"    Can access {author}'s scenarios: {can_access}")
    
    print(f"\n🎉 Authentication Models demo completed!")
