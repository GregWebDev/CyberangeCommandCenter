# Microsoft Sentinel Integration

This document describes how to integrate the Cyberange Command Center with Microsoft Sentinel using the Azure Monitor Data Collector API.

## Overview

The `sentinel_emitter.py` module provides functionality to send security alerts from the Cyberange Command Center to Microsoft Sentinel via the Azure Monitor Data Collector API. It uses HMAC-SHA256 authentication and supports both single alerts and batch processing.

## Features

- ✅ HMAC-SHA256 authentication for Azure Monitor API
- ✅ Environment variable configuration
- ✅ Custom Log-Type: `CyberangeAlerts`
- ✅ Single alert and batch alert support
- ✅ Comprehensive error handling and logging
- ✅ Fallback mode when Sentinel is not configured
- ✅ Integration with existing FastAPI routes

## Setup

### 1. Azure Log Analytics Workspace

First, you need an Azure Log Analytics workspace with the Data Collector API enabled:

1. Go to your Azure portal
2. Navigate to your Log Analytics workspace
3. Go to **Agents management** → **Logs**
4. Note down your **Workspace ID** and **Primary Key**

### 2. Environment Configuration

Create a `.env` file in your project root (or set environment variables):

```bash
# Copy the example configuration
cp sentinel_config_example.env .env

# Edit the .env file with your actual values
SENTINEL_WORKSPACE_ID=your-workspace-id-here
SENTINEL_WORKSPACE_KEY=your-workspace-key-here
ENVIRONMENT=Production
```

### 3. Install Dependencies

The required dependencies are already included in `requirements.txt`:

```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage

```python
from sentinel_emitter import SentinelEmitter

# Initialize emitter (uses environment variables)
emitter = SentinelEmitter()

# Send a single alert
alert_data = {
    'scenario': 'Phishing Campaign Detected',
    'severity': 'High',
    'actor': 'attacker@malicious.com',
    'technique': 'Spear Phishing',
    'details': {
        'campaign_id': 'PHISH-001',
        'recipient_count': 150
    }
}

result = emitter.send_alert(alert_data)
if result['success']:
    print("Alert sent successfully!")
```

### Convenience Function

```python
from sentinel_emitter import send_to_sentinel

# Send alert using convenience function
result = send_to_sentinel({
    'scenario': 'Malware Detected',
    'severity': 'Critical',
    'actor': 'malware@infected.com'
})
```

### Batch Alerts

```python
# Send multiple alerts at once
alerts = [
    {
        'scenario': 'Suspicious Login Attempt',
        'severity': 'Medium',
        'actor': 'user@company.com'
    },
    {
        'scenario': 'Data Exfiltration Detected',
        'severity': 'High',
        'actor': 'insider@company.com'
    }
]

result = emitter.send_batch_alerts(alerts)
```

### Integration with Existing Code

The Sentinel integration is automatically enabled in your existing FastAPI routes. When you send alerts via the `/emit-alert` endpoint, they will be automatically forwarded to Microsoft Sentinel (if configured).

## Testing

### Test the Integration

Run the test script to verify your configuration:

```bash
python test_sentinel_integration.py
```

This will:
1. Test the connection to Microsoft Sentinel
2. Send a test alert
3. Test batch alert functionality
4. Verify the convenience function

### Manual Testing

You can also test individual components:

```python
from sentinel_emitter import SentinelEmitter

# Test connection
emitter = SentinelEmitter()
test_result = emitter.test_connection()
print(test_result)
```

## Alert Data Format

Alerts sent to Sentinel are formatted with the following structure:

```json
{
    "TimeGenerated": "2024-01-15T10:30:00Z",
    "AlertType": "CyberangeAlert",
    "Scenario": "Phishing Campaign Detected",
    "Actor": "attacker@malicious.com",
    "Technique": "Spear Phishing",
    "Severity": "High",
    "Source": "CyberangeCommandCenter",
    "Details": {
        "campaign_id": "PHISH-001",
        "recipient_count": 150
    },
    "AlertId": "cyberange-20240115-103000",
    "Environment": "Production",
    "Version": "1.0.0"
}
```

## Sentinel Queries

Once alerts are in Sentinel, you can query them using KQL:

### Basic Queries

```kql
// All Cyberange alerts
CyberangeAlerts
| order by TimeGenerated desc

// High severity alerts
CyberangeAlerts
| where Severity == "High"
| order by TimeGenerated desc

// Phishing-related alerts
CyberangeAlerts
| where Scenario contains "Phishing"
| order by TimeGenerated desc

// Alerts by actor
CyberangeAlerts
| where Actor contains "malicious"
| summarize count() by Actor
```

### Advanced Queries

```kql
// Alert trends over time
CyberangeAlerts
| summarize count() by bin(TimeGenerated, 1h), Severity
| render timechart

// Top attack techniques
CyberangeAlerts
| summarize count() by Technique
| order by count_ desc

// Recent high-priority alerts
CyberangeAlerts
| where TimeGenerated > ago(24h)
| where Severity in ("High", "Critical")
| project TimeGenerated, Scenario, Actor, Severity, Details
```

## Custom Log Analytics Tables

The alerts are stored in a custom table called `CyberangeAlerts_CL` in your Log Analytics workspace. You can:

1. Create custom dashboards
2. Set up alert rules
3. Configure automated responses
4. Create workbooks for analysis

## Troubleshooting

### Common Issues

1. **Authentication Errors**
   - Verify your workspace ID and key are correct
   - Ensure the workspace key is the primary key (not secondary)

2. **Connection Timeouts**
   - Check your network connectivity to Azure
   - Verify firewall settings allow outbound HTTPS to `*.ods.opinsights.azure.com`

3. **Missing Alerts in Sentinel**
   - Check the Log Analytics workspace for the `CyberangeAlerts_CL` table
   - Verify the custom log type is properly configured
   - Check the application logs for error messages

### Debug Mode

Enable debug logging to see detailed information:

```python
import logging
logging.basicConfig(level=logging.DEBUG)

# Your Sentinel operations will now show detailed logs
```

### Fallback Mode

If Sentinel is not configured, the system will automatically fall back to simulation mode. You'll see messages like:

```
Alert processed in fallback mode (Sentinel not configured)
```

## Security Considerations

1. **Workspace Key Security**
   - Store workspace keys securely (Azure Key Vault recommended for production)
   - Rotate keys regularly
   - Use environment variables, never hardcode keys

2. **Network Security**
   - Ensure outbound HTTPS connectivity to Azure
   - Consider using private endpoints for enhanced security

3. **Data Privacy**
   - Review what data is being sent to Sentinel
   - Ensure compliance with your organization's data policies

## Performance

- Single alerts: ~100-200ms processing time
- Batch alerts: More efficient for multiple alerts
- Automatic retry logic for transient failures
- Configurable timeouts

## Support

For issues with the Sentinel integration:

1. Check the application logs
2. Run the test script
3. Verify your Azure configuration
4. Review the troubleshooting section above

## API Reference

### SentinelEmitter Class

#### Methods

- `__init__(workspace_id=None, workspace_key=None)`: Initialize emitter
- `send_alert(alert_data)`: Send single alert
- `send_batch_alerts(alerts)`: Send multiple alerts
- `test_connection()`: Test connection to Sentinel

### Convenience Functions

- `send_to_sentinel(alert_data, workspace_id=None, workspace_key=None)`: Send single alert

### Response Format

All methods return a dictionary with:
- `success`: Boolean indicating success/failure
- `status_code`: HTTP status code (if applicable)
- `message`: Human-readable message
- `error`: Error details (if failed)
- `alert_id`: Unique alert identifier
- `processing_time`: Processing time in milliseconds
