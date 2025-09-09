"""
Authentication and Authorization Routes

This module provides FastAPI routes for user authentication, session management,
and RBAC-protected promptbook operations.

Author: Cyberange Command Center
Version: 1.0.0
"""

from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from fastapi.security import HTTPBearer
from typing import Dict, Any, List, Optional
import logging
from datetime import datetime, timezone, timedelta

from auth_models import User, UserSession, UserRole, Permission, user_manager, AuthRequest, AuthResponse
from auth_dependencies import (
    get_current_user, get_current_session, require_permission, require_role,
    require_emit_alert, require_read_scenario, require_create_scenario,
    require_admin, require_editor_or_higher, AuthenticationError, AuthorizationError
)
from promptbook_loader import PromptbookLoader, load_and_emit
from logging_config import get_logger

# Configure logging
logger = get_logger("auth_routes")

# Create router instance
router = APIRouter(prefix="/auth", tags=["Authentication & Authorization"])

# Security scheme
security = HTTPBearer(auto_error=False)


@router.post("/login", response_model=AuthResponse)
async def login(auth_request: AuthRequest, response: Response):
    """
    Authenticate user and create session.
    
    Args:
        auth_request: Authentication credentials
        response: FastAPI response object for setting cookies
        
    Returns:
        AuthResponse: Authentication result with session information
    """
    try:
        # Authenticate user
        user = user_manager.authenticate_user(auth_request.username, auth_request.password)
        if not user:
            logger.warning(f"Failed authentication attempt for user: {auth_request.username}")
            return AuthResponse(
                success=False,
                message="Invalid username or password"
            )
        
        # Create session
        session = user_manager.create_session(user, duration_hours=24)
        
        # Set session cookie
        response.set_cookie(
            key="session_id",
            value=session.session_id,
            httponly=True,
            secure=True,
            samesite="strict",
            max_age=86400  # 24 hours
        )
        
        logger.info(f"User {user.username} logged in successfully")
        
        return AuthResponse(
            success=True,
            session_id=session.session_id,
            user=user,
            message=f"Welcome back, {user.username}!",
            expires_at=session.expires_at
        )
        
    except Exception as e:
        logger.error(f"Login error: {e}", exc_info=True)
        return AuthResponse(
            success=False,
            message=f"Login failed: {str(e)}"
        )


@router.post("/logout")
async def logout(
    response: Response,
    session: UserSession = Depends(get_current_session)
):
    """
    Logout user and invalidate session.
    
    Args:
        response: FastAPI response object for clearing cookies
        session: Current user session
        
    Returns:
        Dict: Logout confirmation
    """
    try:
        # Invalidate session
        user_manager.invalidate_session(session.session_id)
        
        # Clear session cookie
        response.delete_cookie(key="session_id")
        
        logger.info(f"User {session.username} logged out successfully")
        
        return {
            "success": True,
            "message": "Logged out successfully"
        }
        
    except Exception as e:
        logger.error(f"Logout error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Logout failed: {str(e)}"
        )


@router.get("/me", response_model=User)
async def get_current_user_info(user: User = Depends(get_current_user)):
    """
    Get current user information.
    
    Args:
        user: Current authenticated user
        
    Returns:
        User: Current user information
    """
    return user


@router.get("/session", response_model=UserSession)
async def get_session_info(session: UserSession = Depends(get_current_session)):
    """
    Get current session information.
    
    Args:
        session: Current user session
        
    Returns:
        UserSession: Current session information
    """
    return session


@router.get("/permissions")
async def get_user_permissions(user: User = Depends(get_current_user)):
    """
    Get current user's permissions.
    
    Args:
        user: Current authenticated user
        
    Returns:
        Dict: User permissions and role information
    """
    return {
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role,
        "permissions": list(user.get_effective_permissions()),
        "is_active": user.is_active
    }


@router.post("/promptbook/load")
async def load_promptbook_with_rbac(
    file_path: str,
    user: User = Depends(require_read_scenario)
):
    """
    Load a promptbook file with RBAC validation.
    
    Args:
        file_path: Path to the YAML promptbook file
        user: Current authenticated user with read_scenario permission
        
    Returns:
        Dict: Loaded promptbook data with RBAC filtering
    """
    try:
        loader = PromptbookLoader(validate_on_load=True, rbac_enabled=True)
        promptbook_data = loader.load_promptbook(file_path, user)
        
        if promptbook_data is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Promptbook file not found: {file_path}"
            )
        
        # Return summary with RBAC information
        return {
            "file_name": promptbook_data["file_name"],
            "metadata": promptbook_data.get("metadata", {}),
            "summary": {
                "total_scenarios": promptbook_data["total_scenarios"],
                "valid_scenarios": promptbook_data["valid_count"],
                "invalid_scenarios": promptbook_data["invalid_count"],
                "rbac_denied_scenarios": promptbook_data["rbac_denied_count"]
            },
            "valid_scenarios": list(promptbook_data["valid_scenarios"].keys()),
            "invalid_scenarios": list(promptbook_data["invalid_scenarios"].keys()),
            "rbac_denied_scenarios": list(promptbook_data["rbac_denied_scenarios"].keys()),
            "user": {
                "username": user.username,
                "role": user.role
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error loading promptbook: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to load promptbook: {str(e)}"
        )


@router.post("/promptbook/emit")
async def emit_promptbook_with_rbac(
    file_path: str,
    api_base_url: str = "http://localhost:8000",
    emit_alerts: bool = True,
    user: User = Depends(require_emit_alert)
):
    """
    Load and emit alerts from a promptbook file with RBAC validation.
    
    Args:
        file_path: Path to the YAML promptbook file
        api_base_url: Base URL for the API endpoint
        emit_alerts: Whether to actually emit alerts
        user: Current authenticated user with emit_alert permission
        
    Returns:
        Dict: Execution results with RBAC information
    """
    try:
        result = load_and_emit(file_path, api_base_url, emit_alerts, user)
        
        # Add user information to result
        result["user"] = {
            "username": user.username,
            "role": user.role
        }
        
        return result
        
    except Exception as e:
        logger.error(f"Error emitting promptbook: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to emit promptbook: {str(e)}"
        )


@router.get("/promptbook/scenarios/{scenario_name}")
async def get_scenario_with_rbac(
    file_path: str,
    scenario_name: str,
    user: User = Depends(require_read_scenario)
):
    """
    Get a specific scenario from a promptbook file with RBAC validation.
    
    Args:
        file_path: Path to the YAML promptbook file
        scenario_name: Name of the scenario to retrieve
        user: Current authenticated user with read_scenario permission
        
    Returns:
        Dict: Scenario data if accessible
    """
    try:
        loader = PromptbookLoader(validate_on_load=True, rbac_enabled=True)
        promptbook_data = loader.load_promptbook(file_path, user)
        
        if promptbook_data is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Promptbook file not found: {file_path}"
            )
        
        # Check if scenario exists
        if scenario_name not in promptbook_data["scenarios"]:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scenario '{scenario_name}' not found in promptbook"
            )
        
        # Check if user can access this scenario
        if scenario_name in promptbook_data["valid_scenarios"]:
            scenario_info = promptbook_data["valid_scenarios"][scenario_name]
            return {
                "scenario_name": scenario_name,
                "scenario_data": scenario_info["raw_data"],
                "alert_model": scenario_info["alert_model"].model_dump(mode="json"),
                "access_status": "granted",
                "user": {
                    "username": user.username,
                    "role": user.role
                }
            }
        elif scenario_name in promptbook_data["rbac_denied_scenarios"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied to scenario '{scenario_name}' - insufficient permissions"
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Scenario '{scenario_name}' is invalid"
            )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting scenario: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get scenario: {str(e)}"
        )


@router.get("/admin/users")
async def list_users(admin_user: User = Depends(require_admin)):
    """
    List all users (admin only).
    
    Args:
        admin_user: Current authenticated admin user
        
    Returns:
        List: All users in the system
    """
    try:
        users = []
        for user in user_manager.users.values():
            users.append({
                "user_id": user.user_id,
                "username": user.username,
                "email": user.email,
                "role": user.role,
                "is_active": user.is_active,
                "created_at": user.created_at,
                "last_login": user.last_login
            })
        
        return {
            "users": users,
            "total_count": len(users),
            "requested_by": {
                "username": admin_user.username,
                "role": admin_user.role
            }
        }
        
    except Exception as e:
        logger.error(f"Error listing users: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to list users: {str(e)}"
        )


@router.get("/admin/sessions")
async def list_sessions(admin_user: User = Depends(require_admin)):
    """
    List all active sessions (admin only).
    
    Args:
        admin_user: Current authenticated admin user
        
    Returns:
        List: All active sessions
    """
    try:
        sessions = []
        for session in user_manager.sessions.values():
            if session.is_active():
                sessions.append({
                    "session_id": session.session_id,
                    "user_id": session.user_id,
                    "username": session.username,
                    "role": session.role,
                    "created_at": session.created_at,
                    "expires_at": session.expires_at,
                    "is_valid": session.is_valid
                })
        
        return {
            "sessions": sessions,
            "total_count": len(sessions),
            "requested_by": {
                "username": admin_user.username,
                "role": admin_user.role
            }
        }
        
    except Exception as e:
        logger.error(f"Error listing sessions: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to list sessions: {str(e)}"
        )


@router.delete("/admin/sessions/{session_id}")
async def invalidate_session(
    session_id: str,
    admin_user: User = Depends(require_admin)
):
    """
    Invalidate a specific session (admin only).
    
    Args:
        session_id: Session ID to invalidate
        admin_user: Current authenticated admin user
        
    Returns:
        Dict: Invalidation result
    """
    try:
        success = user_manager.invalidate_session(session_id)
        
        if success:
            logger.info(f"Session {session_id} invalidated by admin {admin_user.username}")
            return {
                "success": True,
                "message": f"Session {session_id} invalidated successfully"
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Session {session_id} not found"
            )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error invalidating session: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to invalidate session: {str(e)}"
        )


@router.post("/admin/cleanup-sessions")
async def cleanup_expired_sessions(admin_user: User = Depends(require_admin)):
    """
    Clean up expired sessions (admin only).
    
    Args:
        admin_user: Current authenticated admin user
        
    Returns:
        Dict: Cleanup result
    """
    try:
        # Get count before cleanup
        before_count = len(user_manager.sessions)
        
        # Clean up expired sessions
        user_manager.cleanup_expired_sessions()
        
        # Get count after cleanup
        after_count = len(user_manager.sessions)
        cleaned_count = before_count - after_count
        
        logger.info(f"Cleaned up {cleaned_count} expired sessions by admin {admin_user.username}")
        
        return {
            "success": True,
            "message": f"Cleaned up {cleaned_count} expired sessions",
            "sessions_before": before_count,
            "sessions_after": after_count,
            "cleaned_count": cleaned_count
        }
        
    except Exception as e:
        logger.error(f"Error cleaning up sessions: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to cleanup sessions: {str(e)}"
        )


# Example usage and testing
if __name__ == "__main__":
    import logging
    
    # Set up logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s'
    )
    
    print("=== Authentication Routes Demo ===")
    print()
    
    # Test user authentication
    print("🔐 Testing User Authentication:")
    admin_user = user_manager.authenticate_user("admin", "password123")
    if admin_user:
        print(f"✅ Admin authenticated: {admin_user.username} ({admin_user.role})")
        
        # Create session
        session = user_manager.create_session(admin_user, duration_hours=1)
        print(f"✅ Session created: {session.session_id}")
        
        # Test permissions
        print(f"\n🔑 Testing Permissions:")
        print(f"  Can emit alerts: {admin_user.has_permission(Permission.EMIT_ALERT)}")
        print(f"  Can read scenarios: {admin_user.has_permission(Permission.READ_SCENARIO)}")
        print(f"  Can manage users: {admin_user.has_permission(Permission.MANAGE_USERS)}")
    
    print(f"\n🎉 Authentication Routes demo completed!")
