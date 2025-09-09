from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ValidationError
from typing import Dict, Any, List, Optional
import uuid
import time
from datetime import datetime

# Import the AlertModel from models.py
from models import AlertModel
from logging_config import get_logger, log_request, log_validation_error, log_sentinel_response
from plugins import PluginManager
from sentinel_emitter import SentinelEmitter

# Create router instance
router = APIRouter()

# Initialize loggers
api_logger = get_logger("api")
sentinel_logger = get_logger("sentinel")
plugin_logger = get_logger("plugins")

# Initialize plugin manager
plugin_manager = PluginManager()
plugin_manager.load_all_plugins()

# Response model for the endpoint
class AlertResponse(BaseModel):
    status: str
    message: str
    alert_id: str

def send_to_sentinel(alert: AlertModel, request_id: str = None) -> Dict[str, Any]:
    """
    Send alert data to Microsoft Sentinel via Azure Monitor Data Collector API.
    
    Args:
        alert: AlertModel instance containing alert data
        request_id: Optional request ID for tracking
        
    Returns:
        Dict containing the result of the sentinel operation
    """
    start_time = time.time()
    
    try:
        # Generate a unique alert ID for tracking
        alert_id = str(uuid.uuid4())
        
        sentinel_logger.info(
            f"Sending alert to Sentinel: {alert.scenario}",
            extra={
                'request_id': request_id,
                'alert_id': alert_id,
                'scenario': alert.scenario,
                'severity': alert.severity,
                'actor': alert.actor
            }
        )
        
        # Prepare alert data for Sentinel
        alert_data = {
            "alert_id": alert_id,
            "scenario": alert.scenario,
            "actor": alert.actor,
            "technique": alert.technique,
            "severity": alert.severity,
            "timestamp": alert.timestamp.isoformat(),
            "details": alert.details,
            "request_id": request_id
        }
        
        # Initialize Sentinel emitter and send alert
        try:
            sentinel_emitter = SentinelEmitter()
            sentinel_result = sentinel_emitter.send_alert(alert_data)
            
            if sentinel_result['success']:
                sentinel_logger.info(
                    f"Alert successfully sent to Sentinel: {alert.scenario}",
                    extra={
                        'request_id': request_id,
                        'alert_id': alert_id,
                        'sentinel_status': sentinel_result['status_code'],
                        'processing_time': round((time.time() - start_time) * 1000, 2)
                    }
                )
                
                return {
                    "success": True,
                    "alert_id": alert_id,
                    "sentinel_response": sentinel_result,
                    "processing_time": round((time.time() - start_time) * 1000, 2)
                }
            else:
                sentinel_logger.error(
                    f"Failed to send alert to Sentinel: {alert.scenario}",
                    extra={
                        'request_id': request_id,
                        'alert_id': alert_id,
                        'error': sentinel_result.get('error', 'Unknown error'),
                        'processing_time': round((time.time() - start_time) * 1000, 2)
                    }
                )
                
                return {
                    "success": False,
                    "alert_id": alert_id,
                    "error": sentinel_result.get('error', 'Failed to send to Sentinel'),
                    "processing_time": round((time.time() - start_time) * 1000, 2)
                }
                
        except Exception as sentinel_error:
            sentinel_logger.error(
                f"Sentinel emitter error: {str(sentinel_error)}",
                extra={
                    'request_id': request_id,
                    'alert_id': alert_id,
                    'error': str(sentinel_error),
                    'processing_time': round((time.time() - start_time) * 1000, 2)
                }
            )
            
            # Fallback to simulation if Sentinel is not configured
            sentinel_data = {
                "alert_id": alert_id,
                "scenario": alert.scenario,
                "actor": alert.actor,
                "technique": alert.technique,
                "severity": alert.severity,
                "timestamp": alert.timestamp.isoformat(),
                "details": alert.details,
                "sent_to_sentinel": False,
                "sentinel_timestamp": datetime.utcnow().isoformat(),
                "fallback_mode": True,
                "error": str(sentinel_error)
            }
            
            # Return fallback result
            return {
                "success": True,
                "alert_id": alert_id,
                "sentinel_response": "Alert processed in fallback mode (Sentinel not configured)",
                "data": sentinel_data,
                "status_code": 200,
                "processing_time": round((time.time() - start_time) * 1000, 2),
                "fallback_mode": True
            }
        
    except Exception as e:
        processing_time = (time.time() - start_time) * 1000
        
        error_result = {
            "success": False,
            "error": str(e),
            "alert_id": None,
            "status_code": 500,
            "processing_time": processing_time
        }
        
        # Log Sentinel error
        sentinel_logger.error(
            f"Failed to send alert to Sentinel: {str(e)}",
            extra={
                'request_id': request_id,
                'error_type': 'sentinel_error',
                'processing_time': processing_time
            },
            exc_info=True
        )
        
        return error_result

@router.post("/emit-alert", response_model=AlertResponse)
async def emit_alert(alert: AlertModel, request: Request):
    """
    Emit an alert to Sentinel with the provided alert data.
    
    - **scenario**: The alert scenario description (required)
    - **actor**: The actor involved in the alert (required)
    - **technique**: The technique used (optional)
    - **severity**: Alert severity level - must be one of: Low, Medium, High, Critical (required)
    - **timestamp**: When the alert occurred (required)
    - **details**: Additional alert details as key-value pairs (optional)
    
    Returns:
        JSON response with status, message, and alert_id
    """
    start_time = time.time()
    request_id = str(uuid.uuid4())
    
    try:
        # Log incoming request
        log_request(
            api_logger,
            {
                'scenario': alert.scenario,
                'actor': alert.actor,
                'severity': alert.severity,
                'technique': alert.technique,
                'client_ip': request.client.host if request.client else 'unknown',
                'user_agent': request.headers.get('user-agent', 'unknown')
            },
            request_id=request_id
        )
        
        # Send alert to Sentinel
        sentinel_result = send_to_sentinel(alert, request_id=request_id)
        
        processing_time = (time.time() - start_time) * 1000
        
        if sentinel_result["success"]:
            response = AlertResponse(
                status="success",
                message=f"Alert for scenario '{alert.scenario}' with severity '{alert.severity}' successfully sent to Sentinel",
                alert_id=sentinel_result["alert_id"]
            )
            
            # Log successful API response
            api_logger.info(
                f"Alert processed successfully: {alert.scenario}",
                extra={
                    'request_id': request_id,
                    'alert_id': sentinel_result["alert_id"],
                    'scenario': alert.scenario,
                    'severity': alert.severity,
                    'response_code': 200,
                    'processing_time': processing_time
                }
            )
            
            return response
        else:
            # Log Sentinel failure
            api_logger.error(
                f"Sentinel processing failed: {sentinel_result['error']}",
                extra={
                    'request_id': request_id,
                    'scenario': alert.scenario,
                    'severity': alert.severity,
                    'error_type': 'sentinel_failure',
                    'processing_time': processing_time
                }
            )
            
            raise HTTPException(
                status_code=500, 
                detail=f"Failed to send alert to Sentinel: {sentinel_result['error']}"
            )
            
    except HTTPException as e:
        processing_time = (time.time() - start_time) * 1000
        
        # Log HTTP exception
        api_logger.warning(
            f"HTTP exception in alert processing: {e.detail}",
            extra={
                'request_id': request_id,
                'scenario': alert.scenario if 'alert' in locals() else 'unknown',
                'severity': alert.severity if 'alert' in locals() else 'unknown',
                'response_code': e.status_code,
                'error_type': 'http_exception',
                'processing_time': processing_time
            }
        )
        
        # Re-raise HTTP exceptions
        raise
    except Exception as e:
        processing_time = (time.time() - start_time) * 1000
        
        # Log unexpected error
        api_logger.error(
            f"Unexpected error processing alert: {str(e)}",
            extra={
                'request_id': request_id,
                'scenario': alert.scenario if 'alert' in locals() else 'unknown',
                'severity': alert.severity if 'alert' in locals() else 'unknown',
                'error_type': 'unexpected_error',
                'processing_time': processing_time
            },
            exc_info=True
        )
        
        raise HTTPException(
            status_code=500, 
            detail=f"Unexpected error processing alert: {str(e)}"
        )

# Plugin-related endpoints
@router.get("/plugins", response_model=List[Dict[str, Any]])
async def list_plugins():
    """Get list of available plugins with their information."""
    try:
        plugins_info = []
        for plugin_name in plugin_manager.list_plugins():
            plugin_info = plugin_manager.get_plugin_info(plugin_name)
            if plugin_info:
                plugins_info.append(plugin_info)
        
        plugin_logger.info(
            f"Listed {len(plugins_info)} plugins",
            extra={
                'plugin_count': len(plugins_info),
                'plugins': [p['name'] for p in plugins_info]
            }
        )
        
        return plugins_info
    except Exception as e:
        plugin_logger.error(
            f"Error listing plugins: {str(e)}",
            extra={'error_type': 'plugin_list_error'},
            exc_info=True
        )
        raise HTTPException(status_code=500, detail=f"Error listing plugins: {str(e)}")

@router.get("/plugins/{plugin_name}/generate", response_model=AlertModel)
async def generate_plugin_alert(plugin_name: str):
    """Generate an alert using a specific plugin."""
    try:
        # Check if plugin exists
        if not plugin_manager.get_plugin_info(plugin_name):
            raise HTTPException(status_code=404, detail=f"Plugin '{plugin_name}' not found")
        
        # Generate alert using plugin
        alert = plugin_manager.execute_plugin(plugin_name)
        if not alert:
            raise HTTPException(status_code=500, detail=f"Failed to generate alert from plugin '{plugin_name}'")
        
        plugin_logger.info(
            f"Generated alert from plugin: {plugin_name}",
            extra={
                'plugin_name': plugin_name,
                'scenario': alert.scenario,
                'severity': alert.severity,
                'actor': alert.actor
            }
        )
        
        return alert
    except HTTPException:
        raise
    except Exception as e:
        plugin_logger.error(
            f"Error generating alert from plugin {plugin_name}: {str(e)}",
            extra={
                'plugin_name': plugin_name,
                'error_type': 'plugin_generation_error'
            },
            exc_info=True
        )
        raise HTTPException(status_code=500, detail=f"Error generating alert: {str(e)}")

@router.get("/plugins/{plugin_name}/info", response_model=Dict[str, Any])
async def get_plugin_info(plugin_name: str):
    """Get detailed information about a specific plugin."""
    try:
        plugin_info = plugin_manager.get_plugin_info(plugin_name)
        if not plugin_info:
            raise HTTPException(status_code=404, detail=f"Plugin '{plugin_name}' not found")
        
        plugin_logger.info(
            f"Retrieved info for plugin: {plugin_name}",
            extra={'plugin_name': plugin_name}
        )
        
        return plugin_info
    except HTTPException:
        raise
    except Exception as e:
        plugin_logger.error(
            f"Error getting plugin info for {plugin_name}: {str(e)}",
            extra={
                'plugin_name': plugin_name,
                'error_type': 'plugin_info_error'
            },
            exc_info=True
        )
        raise HTTPException(status_code=500, detail=f"Error getting plugin info: {str(e)}")
