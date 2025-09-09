#!/usr/bin/env python3
"""
Test script for Microsoft Sentinel integration.

This script demonstrates how to use the sentinel_emitter module
to send alerts to Microsoft Sentinel via the Azure Monitor Data Collector API.

Usage:
    python test_sentinel_integration.py

Environment Variables Required:
    SENTINEL_WORKSPACE_ID - Your Azure Log Analytics workspace ID
    SENTINEL_WORKSPACE_KEY - Your Azure Log Analytics workspace key
"""

import os
import sys
from datetime import datetime, timezone
from sentinel_emitter import SentinelEmitter, send_to_sentinel


def test_sentinel_emitter():
    """Test the Sentinel Emitter functionality."""
    
    print("🔍 Testing Microsoft Sentinel Integration")
    print("=" * 50)
    
    # Check environment variables
    workspace_id = os.getenv('SENTINEL_WORKSPACE_ID')
    workspace_key = os.getenv('SENTINEL_WORKSPACE_KEY')
    
    if not workspace_id or not workspace_key:
        print("❌ Missing required environment variables:")
        print("   SENTINEL_WORKSPACE_ID")
        print("   SENTINEL_WORKSPACE_KEY")
        print("\nPlease set these variables and try again.")
        print("You can copy sentinel_config_example.env to .env and update the values.")
        return False
    
    print(f"✅ Workspace ID: {workspace_id}")
    print(f"✅ Workspace Key: {'*' * (len(workspace_key) - 4) + workspace_key[-4:]}")
    
    try:
        # Initialize the emitter
        print("\n🚀 Initializing Sentinel Emitter...")
        emitter = SentinelEmitter()
        print("✅ Emitter initialized successfully")
        
        # Test connection
        print("\n🔗 Testing connection to Microsoft Sentinel...")
        test_result = emitter.test_connection()
        
        if test_result['success']:
            print("✅ Connection test successful!")
            print(f"   Status Code: {test_result['status_code']}")
            print(f"   Message: {test_result['message']}")
        else:
            print("❌ Connection test failed!")
            print(f"   Error: {test_result.get('error', 'Unknown error')}")
            return False
        
        # Test single alert
        print("\n📤 Sending test alert...")
        test_alert = {
            'scenario': 'Test Phishing Campaign',
            'actor': 'test-attacker@malicious-domain.com',
            'technique': 'Spear Phishing',
            'severity': 'Medium',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'details': {
                'campaign_id': 'TEST-001',
                'recipient_count': 5,
                'test_mode': True,
                'source': 'CyberangeCommandCenter'
            },
            'alert_id': f'test-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        }
        
        result = emitter.send_alert(test_alert)
        
        if result['success']:
            print("✅ Test alert sent successfully!")
            print(f"   Alert ID: {result['alert_id']}")
            print(f"   Scenario: {result['scenario']}")
            print(f"   Status Code: {result['status_code']}")
        else:
            print("❌ Failed to send test alert!")
            print(f"   Error: {result.get('error', 'Unknown error')}")
            return False
        
        # Test batch alerts
        print("\n📦 Testing batch alert sending...")
        batch_alerts = [
            {
                'scenario': 'Batch Test Alert 1',
                'severity': 'Low',
                'actor': 'batch-test-1@example.com',
                'details': {'batch_id': 'BATCH-001', 'test_mode': True},
                'alert_id': f'batch-1-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
            },
            {
                'scenario': 'Batch Test Alert 2',
                'severity': 'High',
                'actor': 'batch-test-2@example.com',
                'details': {'batch_id': 'BATCH-002', 'test_mode': True},
                'alert_id': f'batch-2-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
            }
        ]
        
        batch_result = emitter.send_batch_alerts(batch_alerts)
        
        if batch_result['success']:
            print("✅ Batch alerts sent successfully!")
            print(f"   Alert Count: {batch_result['alert_count']}")
            print(f"   Status Code: {batch_result['status_code']}")
        else:
            print("❌ Failed to send batch alerts!")
            print(f"   Error: {batch_result.get('error', 'Unknown error')}")
            return False
        
        # Test convenience function
        print("\n🎯 Testing convenience function...")
        convenience_alert = {
            'scenario': 'Convenience Function Test',
            'severity': 'Low',
            'actor': 'convenience-test@example.com',
            'details': {'test_type': 'convenience_function', 'test_mode': True},
            'alert_id': f'convenience-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        }
        
        convenience_result = send_to_sentinel(convenience_alert)
        
        if convenience_result['success']:
            print("✅ Convenience function test successful!")
            print(f"   Alert ID: {convenience_result['alert_id']}")
        else:
            print("❌ Convenience function test failed!")
            print(f"   Error: {convenience_result.get('error', 'Unknown error')}")
            return False
        
        print("\n🎉 All tests completed successfully!")
        print("✅ Microsoft Sentinel integration is working correctly")
        print("\n📋 Next Steps:")
        print("   1. Check your Azure Log Analytics workspace for the test alerts")
        print("   2. Look for the 'CyberangeAlerts' custom log type")
        print("   3. Create queries and dashboards in Sentinel using the alert data")
        
        return True
        
    except Exception as e:
        print(f"❌ Unexpected error during testing: {str(e)}")
        return False


def show_usage_examples():
    """Show usage examples for the Sentinel Emitter."""
    
    print("\n📚 Usage Examples")
    print("=" * 50)
    
    print("\n1. Basic Usage:")
    print("""
from sentinel_emitter import SentinelEmitter

# Initialize emitter (uses environment variables)
emitter = SentinelEmitter()

# Send a single alert
alert_data = {
    'scenario': 'Phishing Campaign Detected',
    'severity': 'High',
    'actor': 'attacker@malicious.com',
    'details': {'campaign_id': 'PHISH-001'}
}

result = emitter.send_alert(alert_data)
if result['success']:
    print("Alert sent successfully!")
""")
    
    print("\n2. Convenience Function:")
    print("""
from sentinel_emitter import send_to_sentinel

# Send alert using convenience function
result = send_to_sentinel({
    'scenario': 'Malware Detected',
    'severity': 'Critical',
    'actor': 'malware@infected.com'
})
""")
    
    print("\n3. Batch Alerts:")
    print("""
# Send multiple alerts at once
alerts = [
    {'scenario': 'Alert 1', 'severity': 'Medium'},
    {'scenario': 'Alert 2', 'severity': 'High'}
]

result = emitter.send_batch_alerts(alerts)
""")
    
    print("\n4. Integration with Existing Code:")
    print("""
# In your existing alert processing code
from sentinel_emitter import SentinelEmitter

def process_alert(alert_data):
    # Your existing processing logic
    processed_alert = process_alert_logic(alert_data)
    
    # Send to Sentinel
    sentinel_emitter = SentinelEmitter()
    sentinel_result = sentinel_emitter.send_alert(processed_alert)
    
    return sentinel_result
""")


if __name__ == "__main__":
    print("Microsoft Sentinel Integration Test")
    print("=" * 50)
    
    # Run the tests
    success = test_sentinel_emitter()
    
    if success:
        show_usage_examples()
        sys.exit(0)
    else:
        print("\n❌ Tests failed. Please check your configuration and try again.")
        sys.exit(1)
