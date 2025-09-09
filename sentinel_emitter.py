"""
Microsoft Sentinel Alert Emitter

This module provides functionality to send alert payloads to Microsoft Sentinel
via the Azure Monitor Data Collector API using HMAC-SHA256 authentication.

Requirements:
- Azure Log Analytics workspace ID and key
- Environment variables: SENTINEL_WORKSPACE_ID, SENTINEL_WORKSPACE_KEY
- Custom Log-Type: CyberangeAlerts

Usage:
    from sentinel_emitter import SentinelEmitter
    
    emitter = SentinelEmitter()
    result = emitter.send_alert({
        "scenario": "Phishing Campaign Detected",
        "severity": "High",
        "timestamp": "2024-01-15T10:30:00Z",
        "details": {"campaign_id": "PHISH-001"}
    })
"""

import os
import json
import hmac
import hashlib
import base64
import requests
from datetime import datetime, timezone
from typing import Dict, Any, Optional
import logging

# Configure logging
logger = logging.getLogger(__name__)


class SentinelEmitter:
    """
    Microsoft Sentinel Alert Emitter using Azure Monitor Data Collector API.
    
    This class handles authentication, payload formatting, and transmission
    of security alerts to Microsoft Sentinel via the Azure Monitor API.
    """
    
    def __init__(self, workspace_id: Optional[str] = None, workspace_key: Optional[str] = None):
        """
        Initialize the Sentinel Emitter.
        
        Args:
            workspace_id: Azure Log Analytics workspace ID (optional, will use env var)
            workspace_key: Azure Log Analytics workspace key (optional, will use env var)
        """
        self.workspace_id = workspace_id or os.getenv('SENTINEL_WORKSPACE_ID')
        self.workspace_key = workspace_key or os.getenv('SENTINEL_WORKSPACE_KEY')
        self.log_type = 'CyberangeAlerts'
        
        if not self.workspace_id:
            raise ValueError("SENTINEL_WORKSPACE_ID environment variable is required")
        if not self.workspace_key:
            raise ValueError("SENTINEL_WORKSPACE_KEY environment variable is required")
        
        # Azure Monitor Data Collector API endpoint
        self.api_url = f"https://{self.workspace_id}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01"
        
        logger.info(f"Sentinel Emitter initialized for workspace: {self.workspace_id}")
    
    def _generate_signature(self, content: str, timestamp: str) -> str:
        """
        Generate HMAC-SHA256 signature for Azure Monitor API authentication.
        
        Args:
            content: The JSON payload content
            timestamp: RFC1123 formatted timestamp
            
        Returns:
            Base64 encoded HMAC-SHA256 signature
        """
        # Create the string to sign
        string_to_sign = f"POST\n{len(content)}\napplication/json\nx-ms-date:{timestamp}\n/api/logs"
        
        # Decode the workspace key from base64
        key = base64.b64decode(self.workspace_key)
        
        # Generate HMAC-SHA256 signature
        signature = hmac.new(
            key,
            string_to_sign.encode('utf-8'),
            hashlib.sha256
        ).digest()
        
        # Encode signature to base64
        return base64.b64encode(signature).decode('utf-8')
    
    def _format_alert_payload(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format alert data for Sentinel ingestion.
        
        Args:
            alert_data: Raw alert data from the system
            
        Returns:
            Formatted payload for Sentinel
        """
        # Ensure timestamp is in ISO format
        timestamp = alert_data.get('timestamp')
        if isinstance(timestamp, str):
            try:
                # Parse and reformat timestamp
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                timestamp = dt.isoformat()
            except ValueError:
                # If parsing fails, use current time
                timestamp = datetime.now(timezone.utc).isoformat()
        elif timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()
        
        # Create the formatted payload
        payload = {
            "TimeGenerated": timestamp,
            "AlertType": "CyberangeAlert",
            "Scenario": alert_data.get('scenario', 'Unknown'),
            "Actor": alert_data.get('actor', 'Unknown'),
            "Technique": alert_data.get('technique', 'Unknown'),
            "Severity": alert_data.get('severity', 'Medium'),
            "Source": "CyberangeCommandCenter",
            "Details": alert_data.get('details', {}),
            "AlertId": alert_data.get('alert_id', ''),
            "Environment": os.getenv('ENVIRONMENT', 'Development'),
            "Version": "1.0.0"
        }
        
        # Add any additional fields from the original alert
        for key, value in alert_data.items():
            if key not in payload and key not in ['timestamp', 'scenario', 'actor', 'technique', 'severity', 'details', 'alert_id']:
                payload[f"Custom_{key}"] = value
        
        return payload
    
    def send_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Send a single alert to Microsoft Sentinel.
        
        Args:
            alert_data: Alert data dictionary containing scenario, severity, etc.
            
        Returns:
            Dictionary with success status and response details
        """
        try:
            # Format the alert payload
            formatted_payload = self._format_alert_payload(alert_data)
            
            # Convert to JSON
            json_payload = json.dumps(formatted_payload)
            
            # Generate timestamp in RFC1123 format
            timestamp = datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')
            
            # Generate signature
            signature = self._generate_signature(json_payload, timestamp)
            
            # Prepare headers
            headers = {
                'Content-Type': 'application/json',
                'Authorization': f'SharedKey {self.workspace_id}:{signature}',
                'x-ms-date': timestamp,
                'Log-Type': self.log_type
            }
            
            # Send the request
            logger.info(f"Sending alert to Sentinel: {formatted_payload.get('Scenario', 'Unknown')}")
            response = requests.post(
                self.api_url,
                data=json_payload,
                headers=headers,
                timeout=30
            )
            
            # Check response
            if response.status_code == 200:
                logger.info(f"Alert successfully sent to Sentinel. Status: {response.status_code}")
                return {
                    'success': True,
                    'status_code': response.status_code,
                    'message': 'Alert successfully sent to Sentinel',
                    'alert_id': formatted_payload.get('AlertId', ''),
                    'scenario': formatted_payload.get('Scenario', '')
                }
            else:
                logger.error(f"Failed to send alert to Sentinel. Status: {response.status_code}, Response: {response.text}")
                return {
                    'success': False,
                    'status_code': response.status_code,
                    'error': response.text,
                    'alert_id': formatted_payload.get('AlertId', ''),
                    'scenario': formatted_payload.get('Scenario', '')
                }
                
        except Exception as e:
            logger.error(f"Exception while sending alert to Sentinel: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'alert_id': alert_data.get('alert_id', ''),
                'scenario': alert_data.get('scenario', 'Unknown')
            }
    
    def send_batch_alerts(self, alerts: list[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Send multiple alerts to Microsoft Sentinel in a single batch.
        
        Args:
            alerts: List of alert data dictionaries
            
        Returns:
            Dictionary with batch processing results
        """
        try:
            # Format all alerts
            formatted_alerts = [self._format_alert_payload(alert) for alert in alerts]
            
            # Convert to JSON
            json_payload = json.dumps(formatted_alerts)
            
            # Generate timestamp in RFC1123 format
            timestamp = datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')
            
            # Generate signature
            signature = self._generate_signature(json_payload, timestamp)
            
            # Prepare headers
            headers = {
                'Content-Type': 'application/json',
                'Authorization': f'SharedKey {self.workspace_id}:{signature}',
                'x-ms-date': timestamp,
                'Log-Type': self.log_type
            }
            
            # Send the request
            logger.info(f"Sending batch of {len(alerts)} alerts to Sentinel")
            response = requests.post(
                self.api_url,
                data=json_payload,
                headers=headers,
                timeout=60
            )
            
            # Check response
            if response.status_code == 200:
                logger.info(f"Batch alerts successfully sent to Sentinel. Status: {response.status_code}")
                return {
                    'success': True,
                    'status_code': response.status_code,
                    'message': f'Successfully sent {len(alerts)} alerts to Sentinel',
                    'alert_count': len(alerts)
                }
            else:
                logger.error(f"Failed to send batch alerts to Sentinel. Status: {response.status_code}, Response: {response.text}")
                return {
                    'success': False,
                    'status_code': response.status_code,
                    'error': response.text,
                    'alert_count': len(alerts)
                }
                
        except Exception as e:
            logger.error(f"Exception while sending batch alerts to Sentinel: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'alert_count': len(alerts)
            }
    
    def test_connection(self) -> Dict[str, Any]:
        """
        Test the connection to Microsoft Sentinel by sending a test alert.
        
        Returns:
            Dictionary with test results
        """
        test_alert = {
            'scenario': 'Connection Test',
            'severity': 'Low',
            'actor': 'system@cyberange.local',
            'technique': 'Health Check',
            'details': {
                'test_type': 'connection_test',
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'source': 'CyberangeCommandCenter'
            },
            'alert_id': f'test-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        }
        
        logger.info("Testing connection to Microsoft Sentinel...")
        result = self.send_alert(test_alert)
        
        if result['success']:
            logger.info("Sentinel connection test successful")
        else:
            logger.error(f"Sentinel connection test failed: {result.get('error', 'Unknown error')}")
        
        return result


# Convenience function for quick alert sending
def send_to_sentinel(alert_data: Dict[str, Any], workspace_id: Optional[str] = None, workspace_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Convenience function to send a single alert to Sentinel.
    
    Args:
        alert_data: Alert data dictionary
        workspace_id: Optional workspace ID (uses env var if not provided)
        workspace_key: Optional workspace key (uses env var if not provided)
        
    Returns:
        Dictionary with send results
    """
    emitter = SentinelEmitter(workspace_id, workspace_key)
    return emitter.send_alert(alert_data)


# Example usage and testing
if __name__ == "__main__":
    # Configure logging for testing
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Example alert data
    sample_alert = {
        'scenario': 'Phishing Email Campaign Detected',
        'actor': 'suspicious-sender@malicious-domain.com',
        'technique': 'Spear Phishing with Malicious Attachment',
        'severity': 'High',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'details': {
            'email_subject': 'URGENT: Your Account Security Alert',
            'recipient_count': 150,
            'campaign_id': 'PHISH-2024-001',
            'indicators': ['malicious-domain.com', 'suspicious-sender@malicious-domain.com']
        },
        'alert_id': f'cyberange-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
    }
    
    try:
        # Test the emitter
        emitter = SentinelEmitter()
        
        # Test connection
        print("Testing Sentinel connection...")
        test_result = emitter.test_connection()
        print(f"Test result: {test_result}")
        
        # Send sample alert
        print("\nSending sample alert...")
        result = emitter.send_alert(sample_alert)
        print(f"Send result: {result}")
        
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Please set the following environment variables:")
        print("- SENTINEL_WORKSPACE_ID")
        print("- SENTINEL_WORKSPACE_KEY")
    except Exception as e:
        print(f"Error: {e}")
