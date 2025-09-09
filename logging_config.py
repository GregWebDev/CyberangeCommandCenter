"""
Logging configuration for Cyberange Command Center.

This module provides structured logging configuration with different log levels,
formatters, and handlers for various components of the system.
"""

import logging
import logging.handlers
import os
import json
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path

class StructuredFormatter(logging.Formatter):
    """
    Custom formatter that outputs structured JSON logs.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        """
        Format log record as structured JSON.
        
        Args:
            record: Log record to format
            
        Returns:
            JSON formatted log string
        """
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno
        }
        
        # Add extra fields if present
        if hasattr(record, 'request_id'):
            log_entry['request_id'] = record.request_id
        if hasattr(record, 'user_id'):
            log_entry['user_id'] = record.user_id
        if hasattr(record, 'alert_id'):
            log_entry['alert_id'] = record.alert_id
        if hasattr(record, 'scenario_name'):
            log_entry['scenario_name'] = record.scenario_name
        if hasattr(record, 'plugin_name'):
            log_entry['plugin_name'] = record.plugin_name
        if hasattr(record, 'severity'):
            log_entry['severity'] = record.severity
        if hasattr(record, 'response_code'):
            log_entry['response_code'] = record.response_code
        if hasattr(record, 'processing_time'):
            log_entry['processing_time'] = record.processing_time
        if hasattr(record, 'error_type'):
            log_entry['error_type'] = record.error_type
        if hasattr(record, 'validation_errors'):
            log_entry['validation_errors'] = record.validation_errors
        
        # Add exception info if present
        if record.exc_info:
            log_entry['exception'] = self.formatException(record.exc_info)
        
        return json.dumps(log_entry, ensure_ascii=False)

class StandardFormatter(logging.Formatter):
    """
    Standard formatter for console output with colors.
    """
    
    # Color codes for different log levels
    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',    # Red
        'CRITICAL': '\033[35m', # Magenta
        'RESET': '\033[0m'      # Reset
    }
    
    def format(self, record: logging.LogRecord) -> str:
        """
        Format log record with colors for console output.
        
        Args:
            record: Log record to format
            
        Returns:
            Formatted log string with colors
        """
        # Add color to level name
        level_color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        reset_color = self.COLORS['RESET']
        
        # Format timestamp
        timestamp = datetime.fromtimestamp(record.created).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        
        # Base format
        base_format = f"{timestamp} | {level_color}{record.levelname:8}{reset_color} | {record.name} | {record.getMessage()}"
        
        # Add extra fields if present
        extra_fields = []
        if hasattr(record, 'request_id'):
            extra_fields.append(f"req_id={record.request_id}")
        if hasattr(record, 'alert_id'):
            extra_fields.append(f"alert_id={record.alert_id}")
        if hasattr(record, 'scenario_name'):
            extra_fields.append(f"scenario={record.scenario_name}")
        if hasattr(record, 'plugin_name'):
            extra_fields.append(f"plugin={record.plugin_name}")
        if hasattr(record, 'severity'):
            extra_fields.append(f"severity={record.severity}")
        if hasattr(record, 'response_code'):
            extra_fields.append(f"code={record.response_code}")
        if hasattr(record, 'processing_time'):
            extra_fields.append(f"time={record.processing_time}ms")
        
        if extra_fields:
            base_format += f" | {' '.join(extra_fields)}"
        
        # Add exception info if present
        if record.exc_info:
            base_format += f"\n{self.formatException(record.exc_info)}"
        
        return base_format

def setup_logging(
    log_level: str = "INFO",
    log_file: Optional[str] = None,
    max_file_size: int = 10 * 1024 * 1024,  # 10MB
    backup_count: int = 5,
    enable_console: bool = True,
    enable_json_logs: bool = True
) -> None:
    """
    Setup logging configuration for the application.
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Path to log file (optional)
        max_file_size: Maximum size of log file before rotation
        backup_count: Number of backup files to keep
        enable_console: Whether to enable console logging
        enable_json_logs: Whether to use JSON format for file logs
    """
    
    # Create logs directory if it doesn't exist
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Get root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper()))
    
    # Clear existing handlers
    root_logger.handlers.clear()
    
    # Console handler
    if enable_console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(getattr(logging, log_level.upper()))
        console_formatter = StandardFormatter()
        console_handler.setFormatter(console_formatter)
        root_logger.addHandler(console_handler)
    
    # File handler
    if log_file:
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=max_file_size,
            backupCount=backup_count,
            encoding='utf-8'
        )
        file_handler.setLevel(getattr(logging, log_level.upper()))
        
        if enable_json_logs:
            file_formatter = StructuredFormatter()
        else:
            file_formatter = StandardFormatter()
        
        file_handler.setFormatter(file_formatter)
        root_logger.addHandler(file_handler)
    
    # Configure specific loggers
    configure_component_loggers()

def configure_component_loggers():
    """Configure specific loggers for different components."""
    
    # API logger for request/response logging
    api_logger = logging.getLogger("api")
    api_logger.setLevel(logging.INFO)
    
    # Validation logger for model validation errors
    validation_logger = logging.getLogger("validation")
    validation_logger.setLevel(logging.WARNING)
    
    # Sentinel logger for Sentinel integration
    sentinel_logger = logging.getLogger("sentinel")
    sentinel_logger.setLevel(logging.INFO)
    
    # Plugin logger for plugin operations
    plugin_logger = logging.getLogger("plugins")
    plugin_logger.setLevel(logging.INFO)
    
    # Promptbook logger for promptbook processing
    promptbook_logger = logging.getLogger("promptbook")
    promptbook_logger.setLevel(logging.INFO)
    
    # Security logger for security events
    security_logger = logging.getLogger("security")
    security_logger.setLevel(logging.INFO)

def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance with the specified name.
    
    Args:
        name: Logger name
        
    Returns:
        Logger instance
    """
    return logging.getLogger(name)

def log_request(logger: logging.Logger, request_data: Dict[str, Any], request_id: str = None):
    """
    Log incoming request data.
    
    Args:
        logger: Logger instance
        request_data: Request data dictionary
        request_id: Optional request ID
    """
    extra = {}
    if request_id:
        extra['request_id'] = request_id
    
    logger.info(
        f"Incoming request: {request_data.get('scenario', 'Unknown scenario')}",
        extra=extra
    )

def log_validation_error(logger: logging.Logger, error_details: Dict[str, Any], request_id: str = None):
    """
    Log validation errors.
    
    Args:
        logger: Logger instance
        error_details: Validation error details
        request_id: Optional request ID
    """
    extra = {
        'error_type': 'validation_error',
        'validation_errors': error_details
    }
    if request_id:
        extra['request_id'] = request_id
    
    logger.warning(
        f"Validation error: {error_details.get('message', 'Unknown validation error')}",
        extra=extra
    )

def log_sentinel_response(logger: logging.Logger, response_data: Dict[str, Any], request_id: str = None, processing_time: float = None):
    """
    Log Sentinel response data.
    
    Args:
        logger: Logger instance
        response_data: Sentinel response data
        request_id: Optional request ID
        processing_time: Processing time in milliseconds
    """
    extra = {
        'response_code': response_data.get('status_code', 'unknown'),
        'alert_id': response_data.get('alert_id'),
        'severity': response_data.get('severity')
    }
    if request_id:
        extra['request_id'] = request_id
    if processing_time:
        extra['processing_time'] = processing_time
    
    status = "success" if response_data.get('success', False) else "failure"
    logger.info(
        f"Sentinel response: {status}",
        extra=extra
    )

def log_plugin_operation(logger: logging.Logger, plugin_name: str, operation: str, success: bool, details: Dict[str, Any] = None):
    """
    Log plugin operations.
    
    Args:
        logger: Logger instance
        plugin_name: Name of the plugin
        operation: Operation being performed
        success: Whether the operation was successful
        details: Additional details
    """
    extra = {
        'plugin_name': plugin_name,
        'operation': operation
    }
    if details:
        extra.update(details)
    
    level = logging.INFO if success else logging.ERROR
    status = "successful" if success else "failed"
    
    logger.log(
        level,
        f"Plugin operation {status}: {plugin_name} - {operation}",
        extra=extra
    )

def log_promptbook_processing(logger: logging.Logger, file_path: str, scenarios_processed: int, alerts_generated: int, errors: list):
    """
    Log promptbook processing results.
    
    Args:
        logger: Logger instance
        file_path: Path to the promptbook file
        scenarios_processed: Number of scenarios processed
        alerts_generated: Number of alerts generated
        errors: List of errors encountered
    """
    extra = {
        'file_path': file_path,
        'scenarios_processed': scenarios_processed,
        'alerts_generated': alerts_generated,
        'error_count': len(errors)
    }
    
    if errors:
        extra['errors'] = errors
        logger.warning(
            f"Promptbook processing completed with errors: {file_path}",
            extra=extra
        )
    else:
        logger.info(
            f"Promptbook processing completed successfully: {file_path}",
            extra=extra
        )

# Initialize logging on module import
def initialize_logging():
    """Initialize logging with default configuration."""
    log_file = os.getenv('LOG_FILE', 'logs/cyberange_command_center.log')
    log_level = os.getenv('LOG_LEVEL', 'INFO')
    
    setup_logging(
        log_level=log_level,
        log_file=log_file,
        enable_console=True,
        enable_json_logs=True
    )

# Auto-initialize if not already configured
if not logging.getLogger().handlers:
    initialize_logging()
