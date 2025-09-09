"""
FastAPI Authentication Dependencies

This module provides FastAPI dependency injection for user authentication,
role validation, and RBAC context management.

Author: Cyberange Command Center
Version: 1.0.0
"""

from typing import Optional, List, Annotated
from fastapi import Depends, HTTPException, status, Request, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from datetime import datetime, timezone

from auth_models import (
    User, UserSession, UserRole, Permission, RBACContext,
    user_manager, ROLE_PERMISSIONS
)
from logging_config import get_logger

logger = get_logger("auth_dependencies")

# Security scheme for Bearer token authentication
security = HTTPBearer(auto_error=False)


class AuthenticationError(HTTPException):
    """Custom exception for authentication errors."""
    
    def __init__(self, detail: str = "Authentication failed"):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"}
        )


class AuthorizationError(HTTPException):
    """Custom exception for authorization errors."""
    
    def __init__(self, detail: str = "Insufficient permissions"):
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail
        )


async def get_current_session(
    request: Request,
    authorization: Optional[str] = Header(None),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> UserSession:
    """
    FastAPI dependency to get the current user session.
    
    Args:
        request: FastAPI request object
        authorization: Authorization header value
        credentials: HTTP Bearer credentials
        
    Returns:
        UserSession: Current user session
        
    Raises:
        AuthenticationError: If authentication fails
    """
    session_id = None
    
    # Try to get session ID from different sources
    if credentials and credentials.scheme.lower() == "bearer":
        session_id = credentials.credentials
    elif authorization and authorization.startswith("Bearer "):
        session_id = authorization[7:]  # Remove "Bearer " prefix
    elif "session_id" in request.cookies:
        session_id = request.cookies["session_id"]
    elif "X-Session-ID" in request.headers:
        session_id = request.headers["X-Session-ID"]
    
    if not session_id:
        logger.warning("No session ID provided in request")
        raise AuthenticationError("No session ID provided")
    
    # Get session from user manager
    session = user_manager.get_session(session_id)
    if not session:
        logger.warning(f"Invalid or expired session: {session_id}")
        raise AuthenticationError("Invalid or expired session")
    
    # Update session activity
    logger.debug(f"Session validated for user: {session.username}")
    return session


async def get_current_user(session: UserSession = Depends(get_current_session)) -> User:
    """
    FastAPI dependency to get the current authenticated user.
    
    Args:
        session: Current user session
        
    Returns:
        User: Current authenticated user
        
    Raises:
        AuthenticationError: If user is not found or inactive
    """
    user = user_manager.get_user_by_session(session.session_id)
    if not user:
        logger.error(f"User not found for session: {session.session_id}")
        raise AuthenticationError("User not found")
    
    if not user.is_active:
        logger.warning(f"Inactive user attempted access: {user.username}")
        raise AuthenticationError("User account is inactive")
    
    logger.debug(f"User authenticated: {user.username} ({user.role})")
    return user


def require_permission(permission: Permission):
    """
    FastAPI dependency factory to require a specific permission.
    
    Args:
        permission: Required permission
        
    Returns:
        FastAPI dependency function
    """
    async def permission_dependency(user: User = Depends(get_current_user)) -> User:
        if not user.has_permission(permission):
            logger.warning(f"User {user.username} lacks permission: {permission}")
            raise AuthorizationError(f"Permission required: {permission}")
        return user
    
    return permission_dependency


def require_any_permission(permissions: List[Permission]):
    """
    FastAPI dependency factory to require any of the specified permissions.
    
    Args:
        permissions: List of required permissions (user needs at least one)
        
    Returns:
        FastAPI dependency function
    """
    async def any_permission_dependency(user: User = Depends(get_current_user)) -> User:
        if not user.has_any_permission(permissions):
            logger.warning(f"User {user.username} lacks any of permissions: {permissions}")
            raise AuthorizationError(f"One of these permissions required: {', '.join(permissions)}")
        return user
    
    return any_permission_dependency


def require_all_permissions(permissions: List[Permission]):
    """
    FastAPI dependency factory to require all of the specified permissions.
    
    Args:
        permissions: List of required permissions (user needs all)
        
    Returns:
        FastAPI dependency function
    """
    async def all_permissions_dependency(user: User = Depends(get_current_user)) -> User:
        if not user.has_all_permissions(permissions):
            logger.warning(f"User {user.username} lacks all permissions: {permissions}")
            raise AuthorizationError(f"All of these permissions required: {', '.join(permissions)}")
        return user
    
    return all_permissions_dependency


def require_role(role: UserRole):
    """
    FastAPI dependency factory to require a specific role.
    
    Args:
        role: Required user role
        
    Returns:
        FastAPI dependency function
    """
    async def role_dependency(user: User = Depends(get_current_user)) -> User:
        if user.role != role:
            logger.warning(f"User {user.username} has role {user.role}, required: {role}")
            raise AuthorizationError(f"Role required: {role}")
        return user
    
    return role_dependency


def require_role_or_higher(role: UserRole):
    """
    FastAPI dependency factory to require a specific role or higher.
    Role hierarchy: admin > editor > viewer
    
    Args:
        role: Minimum required role
        
    Returns:
        FastAPI dependency function
    """
    role_hierarchy = {
        UserRole.VIEWER: 1,
        UserRole.EDITOR: 2,
        UserRole.ADMIN: 3
    }
    
    async def role_hierarchy_dependency(user: User = Depends(get_current_user)) -> User:
        user_level = role_hierarchy.get(user.role, 0)
        required_level = role_hierarchy.get(role, 0)
        
        if user_level < required_level:
            logger.warning(f"User {user.username} has role {user.role} (level {user_level}), required: {role} (level {required_level})")
            raise AuthorizationError(f"Role required: {role} or higher")
        return user
    
    return role_hierarchy_dependency


async def get_rbac_context(
    user: User = Depends(get_current_user),
    session: UserSession = Depends(get_current_session),
    scenario_author: Optional[str] = None
) -> RBACContext:
    """
    FastAPI dependency to get RBAC context for request processing.
    
    Args:
        user: Current authenticated user
        session: Current user session
        scenario_author: Optional scenario author for access control
        
    Returns:
        RBACContext: RBAC context object
    """
    return RBACContext(
        user=user,
        session=session,
        scenario_author=scenario_author
    )


async def validate_scenario_access(
    rbac_context: RBACContext = Depends(get_rbac_context)
) -> RBACContext:
    """
    FastAPI dependency to validate scenario access based on author.
    
    Args:
        rbac_context: RBAC context with scenario author
        
    Returns:
        RBACContext: Validated RBAC context
        
    Raises:
        AuthorizationError: If user cannot access scenario
    """
    if not rbac_context.can_access_scenario():
        logger.warning(
            f"User {rbac_context.user.username} cannot access scenario by author: {rbac_context.scenario_author}"
        )
        raise AuthorizationError(f"Cannot access scenarios by author: {rbac_context.scenario_author}")
    
    return rbac_context


# Common permission dependencies
require_emit_alert = require_permission(Permission.EMIT_ALERT)
require_read_alert = require_permission(Permission.READ_ALERT)
require_create_scenario = require_permission(Permission.CREATE_SCENARIO)
require_read_scenario = require_permission(Permission.READ_SCENARIO)
require_update_scenario = require_permission(Permission.UPDATE_SCENARIO)
require_delete_scenario = require_permission(Permission.DELETE_SCENARIO)
require_execute_plugin = require_permission(Permission.EXECUTE_PLUGIN)
require_manage_plugin = require_permission(Permission.MANAGE_PLUGIN)
require_manage_users = require_permission(Permission.MANAGE_USERS)
require_view_logs = require_permission(Permission.VIEW_LOGS)
require_system_admin = require_permission(Permission.SYSTEM_ADMIN)

# Common role dependencies
require_admin = require_role(UserRole.ADMIN)
require_editor = require_role(UserRole.EDITOR)
require_viewer = require_role(UserRole.VIEWER)
require_editor_or_higher = require_role_or_higher(UserRole.EDITOR)
require_admin_or_higher = require_role_or_higher(UserRole.ADMIN)

# Common permission combinations
require_alert_permissions = require_any_permission([
    Permission.EMIT_ALERT,
    Permission.READ_ALERT
])

require_scenario_permissions = require_any_permission([
    Permission.CREATE_SCENARIO,
    Permission.READ_SCENARIO,
    Permission.UPDATE_SCENARIO,
    Permission.DELETE_SCENARIO
])

require_plugin_permissions = require_any_permission([
    Permission.EXECUTE_PLUGIN,
    Permission.MANAGE_PLUGIN
])


# Optional authentication dependencies (for endpoints that work with or without auth)
async def get_current_user_optional(
    request: Request,
    authorization: Optional[str] = Header(None),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> Optional[User]:
    """
    FastAPI dependency to get the current user if authenticated, None otherwise.
    Useful for endpoints that work with or without authentication.
    
    Args:
        request: FastAPI request object
        authorization: Authorization header value
        credentials: HTTP Bearer credentials
        
    Returns:
        Optional[User]: Current user if authenticated, None otherwise
    """
    try:
        session = await get_current_session(request, authorization, credentials)
        user = user_manager.get_user_by_session(session.session_id)
        return user if user and user.is_active else None
    except AuthenticationError:
        return None


async def get_rbac_context_optional(
    user: Optional[User] = Depends(get_current_user_optional),
    scenario_author: Optional[str] = None
) -> Optional[RBACContext]:
    """
    FastAPI dependency to get RBAC context if user is authenticated.
    
    Args:
        user: Optional current user
        scenario_author: Optional scenario author
        
    Returns:
        Optional[RBACContext]: RBAC context if user is authenticated, None otherwise
    """
    if not user:
        return None
    
    # Get session for the user (simplified - in production, you'd want to track this better)
    for session in user_manager.sessions.values():
        if session.user_id == user.user_id and session.is_active():
            return RBACContext(
                user=user,
                session=session,
                scenario_author=scenario_author
            )
    
    return None


# Example usage and testing
if __name__ == "__main__":
    import logging
    from datetime import timedelta
    
    # Set up logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s'
    )
    
    print("=== Authentication Dependencies Demo ===")
    print()
    
    # Test user authentication
    print("🔐 Testing User Authentication:")
    admin_user = user_manager.authenticate_user("admin", "password123")
    if admin_user:
        print(f"✅ Admin authenticated: {admin_user.username} ({admin_user.role})")
        
        # Create session
        session = user_manager.create_session(admin_user, duration_hours=1)
        print(f"✅ Session created: {session.session_id}")
        
        # Test session retrieval
        retrieved_session = user_manager.get_session(session.session_id)
        if retrieved_session:
            print(f"✅ Session retrieved: {retrieved_session.username}")
        
        # Test user retrieval by session
        user_by_session = user_manager.get_user_by_session(session.session_id)
        if user_by_session:
            print(f"✅ User retrieved by session: {user_by_session.username}")
    
    # Test permissions
    print(f"\n🔑 Testing Permission Dependencies:")
    for username in ["admin", "editor", "viewer"]:
        user = user_manager.authenticate_user(username, "password123")
        if user:
            print(f"  {username} ({user.role}):")
            print(f"    Can emit alerts: {user.has_permission(Permission.EMIT_ALERT)}")
            print(f"    Can manage users: {user.has_permission(Permission.MANAGE_USERS)}")
            print(f"    Can create scenarios: {user.has_permission(Permission.CREATE_SCENARIO)}")
    
    # Test role hierarchy
    print(f"\n👑 Testing Role Hierarchy:")
    for username in ["admin", "editor", "viewer"]:
        user = user_manager.authenticate_user(username, "password123")
        if user:
            print(f"  {username} ({user.role}):")
            print(f"    Is admin or higher: {user.role in [UserRole.ADMIN]}")
            print(f"    Is editor or higher: {user.role in [UserRole.ADMIN, UserRole.EDITOR]}")
            print(f"    Is viewer or higher: {user.role in [UserRole.ADMIN, UserRole.EDITOR, UserRole.VIEWER]}")
    
    print(f"\n🎉 Authentication Dependencies demo completed!")
