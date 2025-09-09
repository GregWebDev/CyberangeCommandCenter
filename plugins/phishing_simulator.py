"""
Phishing Simulation Plugin for Cyberange Command Center.

This plugin generates realistic phishing simulation alerts with configurable
parameters for different types of phishing campaigns.
"""

import random
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from .base_plugin import BasePlugin
from models import AlertModel

class PhishingSimulatorPlugin(BasePlugin):
    """
    Plugin for generating phishing simulation alerts.
    
    This plugin creates realistic phishing alerts with configurable scenarios,
    actors, and techniques. It supports various phishing types and can
    generate randomized but realistic data.
    """
    
    def __init__(self):
        super().__init__(
            name="Phishing Simulator",
            version="1.0.0",
            description="Generates realistic phishing simulation alerts for security training"
        )
        
        # Default configuration
        self.config = {
            "phishing_types": [
                "spear_phishing",
                "whaling",
                "credential_harvesting",
                "malware_delivery",
                "business_email_compromise"
            ],
            "severity_levels": ["Low", "Medium", "High", "Critical"],
            "default_severity": "High",
            "include_attachments": True,
            "include_links": True,
            "realistic_domains": True
        }
        
        # Predefined phishing scenarios
        self._phishing_scenarios = {
            "spear_phishing": {
                "scenario": "Spear Phishing Campaign Detected",
                "technique": "Targeted Email Attack with Social Engineering",
                "severity": "High",
                "templates": [
                    "Urgent: Your account has been compromised",
                    "Action Required: Security Alert for Your Account",
                    "Important: Verify your account information",
                    "Security Notice: Unusual activity detected"
                ]
            },
            "whaling": {
                "scenario": "Whaling Attack Targeting Executive",
                "technique": "CEO Fraud and Business Email Compromise",
                "severity": "Critical",
                "templates": [
                    "Confidential: Wire transfer authorization needed",
                    "Urgent: Financial transaction approval required",
                    "Executive: Immediate action required on account",
                    "Priority: Sensitive financial information request"
                ]
            },
            "credential_harvesting": {
                "scenario": "Credential Harvesting Campaign",
                "technique": "Fake Login Page and Credential Theft",
                "severity": "High",
                "templates": [
                    "Your account will be suspended - verify now",
                    "Security update required - login to continue",
                    "Account verification needed - click here",
                    "Password reset required - immediate action"
                ]
            },
            "malware_delivery": {
                "scenario": "Malware Delivery via Phishing",
                "technique": "Malicious Attachment and Link Distribution",
                "severity": "High",
                "templates": [
                    "Invoice attached - please review",
                    "Document for your review - see attachment",
                    "Important document - download required",
                    "Contract details - please open attachment"
                ]
            },
            "business_email_compromise": {
                "scenario": "Business Email Compromise Attempt",
                "technique": "Impersonation and Financial Fraud",
                "severity": "Critical",
                "templates": [
                    "Urgent: Wire transfer to new vendor account",
                    "Confidential: Change payment instructions",
                    "Immediate: Update vendor payment details",
                    "Priority: New bank account for payments"
                ]
            }
        }
        
        # Realistic malicious domains and actors
        self._malicious_domains = [
            "suspicious-domain.com",
            "malicious-site.net",
            "phishing-attack.org",
            "fake-security.com",
            "compromised-mail.net",
            "social-engineering.org"
        ]
        
        self._malicious_actors = [
            "security-alert@malicious-domain.com",
            "noreply@phishing-site.net",
            "admin@fake-security.com",
            "support@compromised-mail.net",
            "urgent@social-engineering.org"
        ]
    
    def generate_alert(self, **kwargs) -> AlertModel:
        """
        Generate a phishing simulation alert.
        
        Args:
            phishing_type: Type of phishing attack (optional, random if not provided)
            severity: Alert severity (optional, uses default if not provided)
            custom_actor: Custom actor email (optional, random if not provided)
            custom_domain: Custom malicious domain (optional, random if not provided)
            include_attachment: Whether to include attachment details (optional)
            include_links: Whether to include malicious links (optional)
            target_department: Target department for the attack (optional)
            campaign_id: Custom campaign ID (optional, auto-generated if not provided)
            
        Returns:
            AlertModel: Configured phishing simulation alert
        """
        # Extract parameters
        phishing_type = kwargs.get('phishing_type', random.choice(self.config["phishing_types"]))
        severity = kwargs.get('severity', self.config["default_severity"])
        custom_actor = kwargs.get('custom_actor')
        custom_domain = kwargs.get('custom_domain')
        include_attachment = kwargs.get('include_attachment', self.config["include_attachments"])
        include_links = kwargs.get('include_links', self.config["include_links"])
        target_department = kwargs.get('target_department', random.choice(["HR", "Finance", "IT", "Executive"]))
        campaign_id = kwargs.get('campaign_id', f"PHISH-SIM-{random.randint(1000, 9999)}")
        
        # Get scenario data
        scenario_data = self._phishing_scenarios.get(phishing_type, self._phishing_scenarios["spear_phishing"])
        
        # Generate actor
        if custom_actor:
            actor = custom_actor
        else:
            actor = random.choice(self._malicious_actors)
        
        # Generate malicious domain
        if custom_domain:
            domain = custom_domain
        else:
            domain = random.choice(self._malicious_domains)
        
        # Generate email subject
        subject_template = random.choice(scenario_data["templates"])
        email_subject = f"{subject_template} - {random.randint(1000, 9999)}"
        
        # Build details
        details = {
            "phishing_type": phishing_type,
            "email_subject": email_subject,
            "sender_domain": domain,
            "target_department": target_department,
            "campaign_id": campaign_id,
            "simulation_mode": True,
            "threat_intel_score": round(random.uniform(7.0, 9.5), 1),
            "recipient_count": random.randint(10, 200),
            "detection_method": "Simulation Engine",
            "affected_systems": [f"WORKSTATION-{random.randint(1, 50)}" for _ in range(random.randint(1, 5))]
        }
        
        # Add attachment details if requested
        if include_attachment:
            attachment_types = ["invoice.pdf", "document.docx", "security_update.exe", "contract.pdf"]
            details.update({
                "attachment_name": random.choice(attachment_types),
                "attachment_hash": self._generate_fake_hash(),
                "attachment_size": f"{random.randint(100, 5000)} KB"
            })
        
        # Add malicious links if requested
        if include_links:
            details.update({
                "malicious_links": [
                    f"https://{domain}/login",
                    f"https://{domain}/verify-account",
                    f"https://{domain}/security-update"
                ],
                "link_click_count": random.randint(1, 25)
            })
        
        # Add social engineering indicators
        details.update({
            "social_engineering_indicators": [
                "Urgency language",
                "Authority impersonation",
                "Fear-based messaging",
                "Suspicious sender domain"
            ],
            "user_behavior": [
                "Email opened",
                "Link clicked" if include_links else "No links clicked",
                "Attachment downloaded" if include_attachment else "No attachments"
            ]
        })
        
        # Create and return AlertModel
        return AlertModel(
            scenario=scenario_data["scenario"],
            actor=actor,
            technique=scenario_data["technique"],
            severity=severity,
            timestamp=datetime.now(timezone.utc),
            details=details
        )
    
    def _generate_fake_hash(self) -> str:
        """Generate a fake hash for simulation purposes."""
        import hashlib
        random_string = f"fake_attachment_{random.randint(1000, 9999)}"
        return hashlib.sha256(random_string.encode()).hexdigest()[:40]
    
    def get_available_types(self) -> List[str]:
        """Get list of available phishing types."""
        return list(self._phishing_scenarios.keys())
    
    def get_scenario_info(self, phishing_type: str) -> Dict[str, Any]:
        """Get information about a specific phishing type."""
        return self._phishing_scenarios.get(phishing_type, {})
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """Validate plugin configuration."""
        required_keys = ["phishing_types", "severity_levels", "default_severity"]
        return all(key in config for key in required_keys)
    
    def configure(self, config: Dict[str, Any]) -> bool:
        """Configure the plugin with new settings."""
        if not self.validate_config(config):
            return False
        
        # Update configuration
        self.config.update(config)
        return True
