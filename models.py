from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any
from datetime import datetime
from logging_config import get_logger, log_validation_error

# Initialize validation logger
validation_logger = get_logger("validation")

# Pydantic model for alert data
class AlertModel(BaseModel):
    scenario: str
    actor: str
    technique: Optional[str] = None
    severity: str = Field(..., description="Alert severity level")
    timestamp: datetime
    details: Dict[str, Any] = Field(default_factory=dict, description="Additional alert details")
    
    @field_validator('severity')
    @classmethod
    def validate_severity(cls, v):
        allowed_severities = ['Low', 'Medium', 'High', 'Critical']
        if v not in allowed_severities:
            # Log validation error
            validation_logger.warning(
                f"Invalid severity value: {v}",
                extra={
                    'error_type': 'validation_error',
                    'field': 'severity',
                    'value': v,
                    'allowed_values': allowed_severities,
                    'validation_errors': {
                        'field': 'severity',
                        'message': f'Severity must be one of: {", ".join(allowed_severities)}',
                        'value': v,
                        'allowed_values': allowed_severities
                    }
                }
            )
            raise ValueError(f'Severity must be one of: {", ".join(allowed_severities)}')
        return v
    
    @field_validator('scenario')
    @classmethod
    def validate_scenario(cls, v):
        if not v or not v.strip():
            validation_logger.warning(
                f"Empty scenario value",
                extra={
                    'error_type': 'validation_error',
                    'field': 'scenario',
                    'value': v,
                    'validation_errors': {
                        'field': 'scenario',
                        'message': 'Scenario cannot be empty',
                        'value': v
                    }
                }
            )
            raise ValueError('Scenario cannot be empty')
        return v.strip()
    
    @field_validator('actor')
    @classmethod
    def validate_actor(cls, v):
        if not v or not v.strip():
            validation_logger.warning(
                f"Empty actor value",
                extra={
                    'error_type': 'validation_error',
                    'field': 'actor',
                    'value': v,
                    'validation_errors': {
                        'field': 'actor',
                        'message': 'Actor cannot be empty',
                        'value': v
                    }
                }
            )
            raise ValueError('Actor cannot be empty')
        return v.strip()
    
    @field_validator('timestamp')
    @classmethod
    def validate_timestamp(cls, v):
        from datetime import timezone, timedelta
        
        if not isinstance(v, datetime):
            validation_logger.warning(
                f"Invalid timestamp type: {type(v)}",
                extra={
                    'error_type': 'validation_error',
                    'field': 'timestamp',
                    'value': str(v),
                    'expected_type': 'datetime',
                    'actual_type': str(type(v)),
                    'validation_errors': {
                        'field': 'timestamp',
                        'message': 'Timestamp must be a datetime object',
                        'value': str(v),
                        'expected_type': 'datetime'
                    }
                }
            )
            raise ValueError('Timestamp must be a datetime object')
        
        # Check if timestamp is in the future (more than 1 hour)
        now = datetime.now(timezone.utc)
        
        # Ensure both datetimes are timezone-aware for comparison
        if v.tzinfo is None:
            # If incoming datetime is naive, assume it's UTC
            v = v.replace(tzinfo=timezone.utc)
        
        if v > now + timedelta(hours=1):
            validation_logger.warning(
                f"Future timestamp detected: {v}",
                extra={
                    'error_type': 'validation_warning',
                    'field': 'timestamp',
                    'value': v.isoformat(),
                    'current_time': now.isoformat(),
                    'validation_errors': {
                        'field': 'timestamp',
                        'message': 'Timestamp is more than 1 hour in the future',
                        'value': v.isoformat(),
                        'current_time': now.isoformat()
                    }
                }
            )
        
        return v
