#!/usr/bin/env python3
"""
Example usage of the Microsoft Sentinel integration.

This script demonstrates how to use the sentinel_emitter module
with the Cyberange Command Center to send alerts to Microsoft Sentinel.
"""

import os
from datetime import datetime, timezone
from sentinel_emitter import SentinelEmitter, send_to_sentinel


def example_single_alert():
    """Example of sending a single alert to Sentinel."""
    
    print("📤 Example: Single Alert")
    print("-" * 30)
    
    # Create a sample phishing alert
    phishing_alert = {
        'scenario': 'Phishing Email Campaign Detected',
        'actor': 'suspicious-sender@malicious-domain.com',
        'technique': 'Spear Phishing with Malicious Attachment',
        'severity': 'High',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'details': {
            'email_subject': 'URGENT: Your Account Security Alert',
            'recipient_count': 150,
            'campaign_id': 'PHISH-2024-001',
            'indicators': [
                'malicious-domain.com',
                'suspicious-sender@malicious-domain.com',
                'malicious-attachment.exe'
            ],
            'target_departments': ['HR', 'Finance'],
            'detection_method': 'Email Security Gateway'
        },
        'alert_id': f'phish-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
    }
    
    # Send using convenience function
    result = send_to_sentinel(phishing_alert)
    
    if result['success']:
        print(f"✅ Alert sent successfully!")
        print(f"   Alert ID: {result['alert_id']}")
        print(f"   Scenario: {result['scenario']}")
    else:
        print(f"❌ Failed to send alert: {result.get('error', 'Unknown error')}")
    
    return result


def example_batch_alerts():
    """Example of sending multiple alerts in a batch."""
    
    print("\n📦 Example: Batch Alerts")
    print("-" * 30)
    
    # Create multiple sample alerts
    batch_alerts = [
        {
            'scenario': 'Suspicious Login Attempt',
            'actor': 'user@company.com',
            'technique': 'Credential Stuffing',
            'severity': 'Medium',
            'details': {
                'login_count': 15,
                'failed_attempts': 12,
                'source_ip': '192.168.1.100',
                'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
            },
            'alert_id': f'login-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        },
        {
            'scenario': 'Data Exfiltration Detected',
            'actor': 'insider@company.com',
            'technique': 'Unauthorized Data Access',
            'severity': 'Critical',
            'details': {
                'data_volume': '2.5 GB',
                'file_types': ['PDF', 'DOCX', 'XLSX'],
                'destination': 'external-cloud-storage.com',
                'sensitive_data_types': ['PII', 'Financial Records']
            },
            'alert_id': f'exfil-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        },
        {
            'scenario': 'Malware Infection',
            'actor': 'malware@infected-system.local',
            'technique': 'Trojan Horse',
            'severity': 'High',
            'details': {
                'malware_family': 'Emotet',
                'infected_systems': ['WORKSTATION-01', 'SERVER-05'],
                'detection_time': datetime.now(timezone.utc).isoformat(),
                'quarantine_status': 'In Progress'
            },
            'alert_id': f'malware-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
        }
    ]
    
    # Initialize emitter and send batch
    try:
        emitter = SentinelEmitter()
        result = emitter.send_batch_alerts(batch_alerts)
        
        if result['success']:
            print(f"✅ Batch alerts sent successfully!")
            print(f"   Alert Count: {result['alert_count']}")
            print(f"   Status Code: {result['status_code']}")
        else:
            print(f"❌ Failed to send batch alerts: {result.get('error', 'Unknown error')}")
            
    except Exception as e:
        print(f"❌ Error initializing emitter: {str(e)}")
        print("   Make sure SENTINEL_WORKSPACE_ID and SENTINEL_WORKSPACE_KEY are set")
    
    return result


def example_plugin_integration():
    """Example of integrating with existing plugins."""
    
    print("\n🔌 Example: Plugin Integration")
    print("-" * 30)
    
    # Simulate a plugin-generated alert
    plugin_alert = {
        'scenario': 'Plugin-Generated Threat Alert',
        'actor': 'threat-actor@external.com',
        'technique': 'Advanced Persistent Threat',
        'severity': 'Critical',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'details': {
            'plugin_name': 'Advanced Threat Detector',
            'plugin_version': '2.1.0',
            'threat_indicators': [
                'C2 communication detected',
                'Lateral movement observed',
                'Data staging activity'
            ],
            'confidence_score': 0.95,
            'mitre_attack_techniques': ['T1071', 'T1021', 'T1005'],
            'affected_systems': ['DC-01', 'FILE-02', 'DB-03']
        },
        'alert_id': f'plugin-{datetime.now().strftime("%Y%m%d-%H%M%S")}'
    }
    
    # Send the plugin alert
    result = send_to_sentinel(plugin_alert)
    
    if result['success']:
        print(f"✅ Plugin alert sent successfully!")
        print(f"   Alert ID: {result['alert_id']}")
        print(f"   Plugin: {plugin_alert['details']['plugin_name']}")
    else:
        print(f"❌ Failed to send plugin alert: {result.get('error', 'Unknown error')}")
    
    return result


def example_custom_fields():
    """Example of sending alerts with custom fields."""
    
    print("\n🎯 Example: Custom Fields")
    print("-" * 30)
    
    # Alert with custom fields
    custom_alert = {
        'scenario': 'Custom Security Event',
        'actor': 'custom-actor@example.com',
        'technique': 'Custom Attack Technique',
        'severity': 'Medium',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'details': {
            'standard_field': 'Standard value',
            'custom_metric': 42,
            'custom_flag': True
        },
        'alert_id': f'custom-{datetime.now().strftime("%Y%m%d-%H%M%S")}',
        # Custom fields will be prefixed with "Custom_"
        'business_unit': 'Finance',
        'compliance_requirement': 'SOX',
        'risk_score': 7.5,
        'geolocation': 'US-East'
    }
    
    result = send_to_sentinel(custom_alert)
    
    if result['success']:
        print(f"✅ Custom alert sent successfully!")
        print(f"   Alert ID: {result['alert_id']}")
        print(f"   Custom fields: business_unit, compliance_requirement, risk_score, geolocation")
    else:
        print(f"❌ Failed to send custom alert: {result.get('error', 'Unknown error')}")
    
    return result


def main():
    """Run all examples."""
    
    print("🚀 Microsoft Sentinel Integration Examples")
    print("=" * 50)
    
    # Check if environment variables are set
    if not os.getenv('SENTINEL_WORKSPACE_ID') or not os.getenv('SENTINEL_WORKSPACE_KEY'):
        print("⚠️  Warning: SENTINEL_WORKSPACE_ID and SENTINEL_WORKSPACE_KEY not set")
        print("   Examples will run in fallback mode")
        print("   Set these environment variables to test with real Sentinel")
        print()
    
    # Run examples
    try:
        example_single_alert()
        example_batch_alerts()
        example_plugin_integration()
        example_custom_fields()
        
        print("\n🎉 All examples completed!")
        print("\n📋 Next Steps:")
        print("   1. Check your Azure Log Analytics workspace for the alerts")
        print("   2. Look for the 'CyberangeAlerts_CL' custom table")
        print("   3. Create KQL queries to analyze the alert data")
        print("   4. Set up dashboards and alert rules in Sentinel")
        
    except Exception as e:
        print(f"\n❌ Error running examples: {str(e)}")
        print("   Make sure the sentinel_emitter module is properly installed")


if __name__ == "__main__":
    main()
