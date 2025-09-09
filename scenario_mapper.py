from models import AlertModel
from datetime import datetime, timezone
from typing import Dict, Any, Optional

class ScenarioMapper:
    """
    Maps scenario names to pre-filled AlertModel instances with realistic security event data.
    """
    
    @staticmethod
    def get_scenario(scenario_name: str, custom_details: Optional[Dict[str, Any]] = None) -> AlertModel:
        """
        Get a pre-filled AlertModel for a specific scenario.
        
        Args:
            scenario_name: Name of the scenario to retrieve
            custom_details: Optional custom details to override or add to the scenario
            
        Returns:
            AlertModel instance with pre-filled data
            
        Raises:
            ValueError: If scenario_name is not found
        """
        scenario_name_lower = scenario_name.lower().replace(" ", "_").replace("-", "_")
        
        if scenario_name_lower in ScenarioMapper._scenarios:
            scenario_data = ScenarioMapper._scenarios[scenario_name_lower].copy()
            
            # Merge custom details if provided
            if custom_details:
                scenario_data["details"].update(custom_details)
            
            return AlertModel(**scenario_data)
        else:
            available_scenarios = list(ScenarioMapper._scenarios.keys())
            raise ValueError(f"Scenario '{scenario_name}' not found. Available scenarios: {available_scenarios}")
    
    @staticmethod
    def list_scenarios() -> list:
        """Return a list of all available scenario names."""
        return list(ScenarioMapper._scenarios.keys())
    
    @staticmethod
    def get_scenario_info(scenario_name: str) -> Dict[str, Any]:
        """Get information about a specific scenario without creating the AlertModel."""
        scenario_name_lower = scenario_name.lower().replace(" ", "_").replace("-", "_")
        
        if scenario_name_lower in ScenarioMapper._scenarios:
            scenario_data = ScenarioMapper._scenarios[scenario_name_lower]
            return {
                "name": scenario_name_lower,
                "scenario": scenario_data["scenario"],
                "actor": scenario_data["actor"],
                "technique": scenario_data.get("technique"),
                "severity": scenario_data["severity"],
                "details_count": len(scenario_data["details"])
            }
        else:
            raise ValueError(f"Scenario '{scenario_name}' not found.")
    
    # Pre-defined security scenarios
    _scenarios = {
        "phishing_campaign": {
            "scenario": "Phishing Email Campaign Detected",
            "actor": "suspicious-sender@malicious-domain.com",
            "technique": "Spear Phishing with Malicious Attachment",
            "severity": "High",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "email_subject": "URGENT: Your Account Security Alert - Action Required",
                "sender_domain": "malicious-domain.com",
                "recipient_count": 150,
                "attachment_name": "security_update.exe",
                "attachment_hash": "a1b2c3d4e5f6789012345678901234567890abcd",
                "ip_address": "192.168.45.123",
                "campaign_id": "PHISH-2024-001",
                "threat_intel_score": 8.5,
                "affected_departments": ["HR", "Finance", "IT"],
                "indicators": [
                    "Suspicious domain registration",
                    "Known malicious attachment hash",
                    "Social engineering tactics",
                    "Urgency language patterns"
                ]
            }
        },
        
        "ransomware_attack": {
            "scenario": "Ransomware Attack in Progress",
            "actor": "unknown@compromised-system.local",
            "technique": "Ransomware Deployment via Network Propagation",
            "severity": "Critical",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "ransomware_family": "Ryuk",
                "encrypted_files": 1250,
                "affected_systems": ["SERVER-01", "WORKSTATION-15", "WORKSTATION-23"],
                "ransom_amount": "0.5 BTC",
                "bitcoin_wallet": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                "encryption_extension": ".ryuk",
                "network_scan_detected": True,
                "lateral_movement_indicators": [
                    "SMB exploitation",
                    "Credential dumping",
                    "PowerShell execution"
                ],
                "containment_status": "In Progress",
                "backup_status": "Compromised"
            }
        },
        
        "insider_threat": {
            "scenario": "Insider Threat Activity Detected",
            "actor": "employee@company.com",
            "technique": "Unauthorized Data Exfiltration",
            "severity": "High",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "employee_id": "EMP-12345",
                "department": "Engineering",
                "data_accessed": ["customer_database", "source_code", "financial_records"],
                "data_volume": "2.3 GB",
                "exfiltration_method": "USB device",
                "access_patterns": [
                    "After hours access",
                    "Bulk data downloads",
                    "Unusual file access patterns"
                ],
                "risk_score": 9.2,
                "hr_notified": True,
                "legal_involved": False,
                "data_classification": "Confidential"
            }
        },
        
        "ddos_attack": {
            "scenario": "DDoS Attack Targeting Web Infrastructure",
            "actor": "botnet@multiple-ips",
            "technique": "Distributed Denial of Service",
            "severity": "Medium",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "attack_type": "HTTP Flood",
                "target_servers": ["web-01.company.com", "web-02.company.com"],
                "peak_traffic": "15.2 Gbps",
                "source_ips": 2500,
                "attack_duration": "2 hours 15 minutes",
                "mitigation_status": "Active",
                "cdn_protection": True,
                "service_impact": "Degraded performance",
                "attack_vectors": [
                    "HTTP GET floods",
                    "POST floods",
                    "Slowloris attacks"
                ]
            }
        },
        
        "malware_infection": {
            "scenario": "Malware Infection Detected",
            "actor": "malware@infected-system.local",
            "technique": "Trojan Horse with Backdoor",
            "severity": "High",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "malware_family": "Emotet",
                "infected_system": "WORKSTATION-42",
                "user": "john.doe@company.com",
                "infection_vector": "Malicious email attachment",
                "file_hash": "b2c3d4e5f6789012345678901234567890abcde",
                "network_connections": [
                    "C2: 185.220.101.42:443",
                    "C2: malware-domain.com:80"
                ],
                "persistence_mechanisms": [
                    "Registry run key",
                    "Scheduled task",
                    "Service installation"
                ],
                "quarantine_status": "Quarantined",
                "threat_intel_matches": 15
            }
        },
        
        "privilege_escalation": {
            "scenario": "Privilege Escalation Attempt Detected",
            "actor": "compromised-account@company.com",
            "technique": "Local Privilege Escalation via Exploit",
            "severity": "High",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "target_system": "SERVER-AD-01",
                "exploit_used": "CVE-2021-34527 (PrintNightmare)",
                "privilege_level": "Administrator",
                "attack_timeline": [
                    "Initial access via phishing",
                    "Credential harvesting",
                    "Privilege escalation attempt"
                ],
                "affected_accounts": ["admin", "service-account"],
                "lateral_movement_attempts": 3,
                "security_controls_bypassed": [
                    "Endpoint detection",
                    "Network segmentation"
                ],
                "containment_actions": [
                    "Account disabled",
                    "System isolated",
                    "Forensic imaging initiated"
                ]
            }
        },
        
        "data_breach": {
            "scenario": "Potential Data Breach Detected",
            "actor": "external-threat@unknown-domain.com",
            "technique": "SQL Injection and Data Exfiltration",
            "severity": "Critical",
            "timestamp": datetime.now(timezone.utc),
            "details": {
                "breach_type": "Database compromise",
                "affected_database": "customer_db_prod",
                "data_types": ["PII", "Payment information", "Account credentials"],
                "records_affected": 50000,
                "breach_duration": "3 days",
                "discovery_method": "Anomaly detection",
                "compliance_impact": ["GDPR", "CCPA", "PCI-DSS"],
                "notification_required": True,
                "forensic_evidence": [
                    "SQL injection logs",
                    "Data exfiltration patterns",
                    "Network traffic analysis"
                ],
                "incident_response_team": "Activated"
            }
        }
    }


# Convenience functions for easy access
def get_scenario(scenario_name: str, custom_details: Optional[Dict[str, Any]] = None) -> AlertModel:
    """Convenience function to get a scenario AlertModel."""
    return ScenarioMapper.get_scenario(scenario_name, custom_details)

def list_scenarios() -> list:
    """Convenience function to list all available scenarios."""
    return ScenarioMapper.list_scenarios()

def get_scenario_info(scenario_name: str) -> Dict[str, Any]:
    """Convenience function to get scenario information."""
    return ScenarioMapper.get_scenario_info(scenario_name)
