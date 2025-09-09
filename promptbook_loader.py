"""
Promptbook Loader Module

This module provides functionality to load YAML files containing scenario definitions,
validate them against the AlertModel, and return a list of valid alert payloads.

Author: Cyberange Command Center
Version: 1.0.0
"""

import os
import yaml
import logging
import requests
from typing import Dict, Any, List, Optional, Union
from datetime import datetime, timezone
from pathlib import Path

from models import AlertModel
from logging_config import get_logger
from auth_models import User, UserRole, Permission, RBACContext

# Configure logging
logger = get_logger("promptbook_loader")


class PromptbookLoader:
    """
    Loads and validates YAML promptbook files containing scenario definitions.
    Includes RBAC validation for scenario access control.
    """
    
    def __init__(self, validate_on_load: bool = True, rbac_enabled: bool = True):
        """
        Initialize the PromptbookLoader.
        
        Args:
            validate_on_load: Whether to validate scenarios against AlertModel on load
            rbac_enabled: Whether to enable RBAC validation for scenario access
        """
        self.validate_on_load = validate_on_load
        self.rbac_enabled = rbac_enabled
        self.loaded_promptbooks: Dict[str, Dict[str, Any]] = {}
        self.validation_errors: List[Dict[str, Any]] = []
        self.rbac_errors: List[Dict[str, Any]] = []
        
    def load_yaml_file(self, file_path: Union[str, Path]) -> Optional[Dict[str, Any]]:
        """
        Load a YAML file and return its contents.
        
        Args:
            file_path: Path to the YAML file
            
        Returns:
            Dict containing YAML contents, or None if loading fails
        """
        file_path = Path(file_path)
        
        if not file_path.exists():
            logger.error(f"YAML file not found: {file_path}")
            return None
            
        if not file_path.suffix.lower() in ['.yaml', '.yml']:
            logger.error(f"File is not a YAML file: {file_path}")
            return None
            
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                content = yaml.safe_load(file)
                logger.info(f"Successfully loaded YAML file: {file_path}")
                return content
                
        except yaml.YAMLError as e:
            logger.error(f"YAML parsing error in {file_path}: {e}")
            return None
        except Exception as e:
            logger.error(f"Error loading YAML file {file_path}: {e}")
            return None
    
    def validate_scenario(self, scenario_data: Dict[str, Any], scenario_name: str = None, 
                         user: Optional[User] = None) -> Optional[AlertModel]:
        """
        Validate a scenario dictionary against the AlertModel and RBAC rules.
        
        Args:
            scenario_data: Dictionary containing scenario data
            scenario_name: Optional name of the scenario for logging
            user: Optional user for RBAC validation
            
        Returns:
            AlertModel instance if valid, None if validation fails
        """
        try:
            # RBAC validation - check if user can access this scenario
            if self.rbac_enabled and user:
                scenario_author = scenario_data.get('author')
                if scenario_author and not user.can_access_scenario_author(scenario_author):
                    error_info = {
                        'scenario_name': scenario_name or 'Unknown',
                        'error': f'User {user.username} cannot access scenario by author: {scenario_author}',
                        'scenario_data': scenario_data,
                        'user': user.username,
                        'scenario_author': scenario_author
                    }
                    self.rbac_errors.append(error_info)
                    
                    logger.warning(f"RBAC validation failed for scenario {scenario_name or 'Unknown'}: User {user.username} cannot access scenario by author {scenario_author}")
                    return None
            
            # Ensure timestamp is a datetime object if it's a string
            if 'timestamp' in scenario_data and isinstance(scenario_data['timestamp'], str):
                try:
                    # Try parsing ISO format first
                    scenario_data['timestamp'] = datetime.fromisoformat(
                        scenario_data['timestamp'].replace('Z', '+00:00')
                    )
                except ValueError:
                    try:
                        # Try parsing common formats
                        scenario_data['timestamp'] = datetime.strptime(
                            scenario_data['timestamp'], '%Y-%m-%d %H:%M:%S'
                        )
                    except ValueError:
                        # Use current time as fallback
                        logger.warning(f"Could not parse timestamp for scenario {scenario_name}, using current time")
                        scenario_data['timestamp'] = datetime.now(timezone.utc)
            
            # Create AlertModel instance (this will validate the data)
            alert_model = AlertModel(**scenario_data)
            
            if scenario_name:
                logger.debug(f"Successfully validated scenario: {scenario_name}")
            else:
                logger.debug("Successfully validated scenario")
                
            return alert_model
            
        except Exception as e:
            error_info = {
                'scenario_name': scenario_name or 'Unknown',
                'error': str(e),
                'scenario_data': scenario_data
            }
            self.validation_errors.append(error_info)
            
            logger.error(f"Validation failed for scenario {scenario_name or 'Unknown'}: {e}")
            return None
    
    def parse_promptbook(self, yaml_content: Dict[str, Any], file_name: str = None, 
                        user: Optional[User] = None) -> Dict[str, Any]:
        """
        Parse YAML content and extract scenario definitions with RBAC validation.
        
        Args:
            yaml_content: Parsed YAML content
            file_name: Optional file name for logging
            user: Optional user for RBAC validation
            
        Returns:
            Dictionary containing parsed promptbook data
        """
        promptbook_data = {
            'file_name': file_name,
            'metadata': {},
            'scenarios': {},
            'valid_scenarios': {},
            'invalid_scenarios': {},
            'rbac_denied_scenarios': {},
            'total_scenarios': 0,
            'valid_count': 0,
            'invalid_count': 0,
            'rbac_denied_count': 0
        }
        
        # Extract metadata if present
        if 'metadata' in yaml_content:
            promptbook_data['metadata'] = yaml_content['metadata']
            logger.debug(f"Found metadata in promptbook: {yaml_content['metadata']}")
        
        # Extract scenarios
        scenarios_section = yaml_content.get('scenarios', yaml_content.get('scenarios', {}))
        
        if not scenarios_section:
            logger.warning(f"No scenarios found in promptbook {file_name or 'Unknown'}")
            return promptbook_data
        
        promptbook_data['total_scenarios'] = len(scenarios_section)
        logger.info(f"Found {promptbook_data['total_scenarios']} scenarios in promptbook")
        
        # Process each scenario
        for scenario_name, scenario_data in scenarios_section.items():
            if not isinstance(scenario_data, dict):
                logger.error(f"Scenario '{scenario_name}' is not a dictionary")
                promptbook_data['invalid_scenarios'][scenario_name] = {
                    'error': 'Scenario data is not a dictionary',
                    'data': scenario_data
                }
                promptbook_data['invalid_count'] += 1
                continue
            
            # Store raw scenario data
            promptbook_data['scenarios'][scenario_name] = scenario_data
            
            # Validate scenario if requested
            if self.validate_on_load:
                alert_model = self.validate_scenario(scenario_data, scenario_name, user)
                
                if alert_model:
                    promptbook_data['valid_scenarios'][scenario_name] = {
                        'alert_model': alert_model,
                        'raw_data': scenario_data
                    }
                    promptbook_data['valid_count'] += 1
                else:
                    # Check if it was an RBAC denial or validation failure
                    rbac_denied = any(
                        error['scenario_name'] == scenario_name and 'cannot access scenario by author' in error['error']
                        for error in self.rbac_errors
                    )
                    
                    if rbac_denied:
                        promptbook_data['rbac_denied_scenarios'][scenario_name] = {
                            'error': 'RBAC access denied',
                            'data': scenario_data,
                            'author': scenario_data.get('author'),
                            'user': user.username if user else None
                        }
                        promptbook_data['rbac_denied_count'] += 1
                    else:
                        promptbook_data['invalid_scenarios'][scenario_name] = {
                            'error': 'Validation failed',
                            'data': scenario_data
                        }
                        promptbook_data['invalid_count'] += 1
            else:
                # If not validating, assume all scenarios are valid
                promptbook_data['valid_scenarios'][scenario_name] = {
                    'raw_data': scenario_data
                }
                promptbook_data['valid_count'] += 1
        
        logger.info(f"Promptbook parsing complete: {promptbook_data['valid_count']} valid, {promptbook_data['invalid_count']} invalid, {promptbook_data['rbac_denied_count']} RBAC denied scenarios")
        return promptbook_data
    
    def load_promptbook(self, file_path: Union[str, Path], user: Optional[User] = None) -> Optional[Dict[str, Any]]:
        """
        Load and parse a promptbook YAML file with RBAC validation.
        
        Args:
            file_path: Path to the YAML file
            user: Optional user for RBAC validation
            
        Returns:
            Dictionary containing parsed promptbook data, or None if loading fails
        """
        file_path = Path(file_path)
        file_name = file_path.name
        
        # Load YAML content
        yaml_content = self.load_yaml_file(file_path)
        if yaml_content is None:
            return None
        
        # Parse the promptbook
        promptbook_data = self.parse_promptbook(yaml_content, file_name, user)
        
        # Store in loaded promptbooks
        self.loaded_promptbooks[file_name] = promptbook_data
        
        logger.info(f"Successfully loaded promptbook: {file_name}")
        return promptbook_data
    
    def get_valid_alert_payloads(self, file_name: str = None) -> List[Dict[str, Any]]:
        """
        Get all valid alert payloads from loaded promptbooks.
        
        Args:
            file_name: Optional specific file name to get payloads from
            
        Returns:
            List of valid alert payload dictionaries
        """
        payloads = []
        
        if file_name:
            # Get payloads from specific file
            if file_name in self.loaded_promptbooks:
                promptbook = self.loaded_promptbooks[file_name]
                for scenario_name, scenario_info in promptbook['valid_scenarios'].items():
                    if 'alert_model' in scenario_info:
                        # Convert AlertModel to dictionary
                        payload = scenario_info['alert_model'].model_dump(mode='json')
                        payload['_source_file'] = file_name
                        payload['_scenario_name'] = scenario_name
                        payloads.append(payload)
            else:
                logger.warning(f"Promptbook '{file_name}' not found in loaded promptbooks")
        else:
            # Get payloads from all loaded promptbooks
            for file_name, promptbook in self.loaded_promptbooks.items():
                for scenario_name, scenario_info in promptbook['valid_scenarios'].items():
                    if 'alert_model' in scenario_info:
                        # Convert AlertModel to dictionary
                        payload = scenario_info['alert_model'].model_dump(mode='json')
                        payload['_source_file'] = file_name
                        payload['_scenario_name'] = scenario_name
                        payloads.append(payload)
        
        logger.info(f"Retrieved {len(payloads)} valid alert payloads")
        return payloads
    
    def get_scenario_summary(self, file_name: str = None) -> Dict[str, Any]:
        """
        Get a summary of scenarios in loaded promptbooks.
        
        Args:
            file_name: Optional specific file name to get summary for
            
        Returns:
            Dictionary containing scenario summary
        """
        summary = {
            'total_files': 0,
            'total_scenarios': 0,
            'valid_scenarios': 0,
            'invalid_scenarios': 0,
            'files': {}
        }
        
        if file_name:
            # Get summary for specific file
            if file_name in self.loaded_promptbooks:
                promptbook = self.loaded_promptbooks[file_name]
                summary['total_files'] = 1
                summary['total_scenarios'] = promptbook['total_scenarios']
                summary['valid_scenarios'] = promptbook['valid_count']
                summary['invalid_scenarios'] = promptbook['invalid_count']
                summary['files'][file_name] = {
                    'total_scenarios': promptbook['total_scenarios'],
                    'valid_scenarios': promptbook['valid_count'],
                    'invalid_scenarios': promptbook['invalid_count'],
                    'metadata': promptbook.get('metadata', {})
                }
            else:
                logger.warning(f"Promptbook '{file_name}' not found in loaded promptbooks")
        else:
            # Get summary for all loaded promptbooks
            for file_name, promptbook in self.loaded_promptbooks.items():
                summary['total_files'] += 1
                summary['total_scenarios'] += promptbook['total_scenarios']
                summary['valid_scenarios'] += promptbook['valid_count']
                summary['invalid_scenarios'] += promptbook['invalid_count']
                summary['files'][file_name] = {
                    'total_scenarios': promptbook['total_scenarios'],
                    'valid_scenarios': promptbook['valid_count'],
                    'invalid_scenarios': promptbook['invalid_count'],
                    'metadata': promptbook.get('metadata', {})
                }
        
        return summary
    
    def get_validation_errors(self) -> List[Dict[str, Any]]:
        """
        Get all validation errors from the last loading operation.
        
        Returns:
            List of validation error dictionaries
        """
        return self.validation_errors.copy()
    
    def clear_validation_errors(self):
        """Clear all validation errors."""
        self.validation_errors.clear()
        logger.debug("Validation errors cleared")
    
    def clear_rbac_errors(self):
        """Clear all RBAC errors."""
        self.rbac_errors.clear()
        logger.debug("RBAC errors cleared")
    
    def get_rbac_errors(self) -> List[Dict[str, Any]]:
        """
        Get all RBAC errors from the last loading operation.
        
        Returns:
            List of RBAC error dictionaries
        """
        return self.rbac_errors.copy()
    
    def validate_user_permissions(self, user: User, required_permissions: List[Permission]) -> bool:
        """
        Validate if user has required permissions for promptbook operations.
        
        Args:
            user: User to validate
            required_permissions: List of required permissions
            
        Returns:
            True if user has all required permissions, False otherwise
        """
        if not user or not user.is_active:
            return False
        
        return user.has_all_permissions(required_permissions)
    
    def reload_promptbook(self, file_path: Union[str, Path], user: Optional[User] = None) -> Optional[Dict[str, Any]]:
        """
        Reload a promptbook file with RBAC validation.
        
        Args:
            file_path: Path to the YAML file
            user: Optional user for RBAC validation
            
        Returns:
            Dictionary containing parsed promptbook data, or None if loading fails
        """
        file_path = Path(file_path)
        file_name = file_path.name
        
        # Clear previous validation and RBAC errors
        self.clear_validation_errors()
        self.clear_rbac_errors()
        
        # Reload the file
        return self.load_promptbook(file_path, user)
    
    def list_loaded_promptbooks(self) -> List[str]:
        """
        Get a list of loaded promptbook file names.
        
        Returns:
            List of loaded promptbook file names
        """
        return list(self.loaded_promptbooks.keys())
    
    def emit_alert(self, alert_payload: Dict[str, Any], api_base_url: str = "http://localhost:8000") -> Dict[str, Any]:
        """
        Emit an alert payload to the FastAPI /emit-alert endpoint.
        
        Args:
            alert_payload: Dictionary containing alert data
            api_base_url: Base URL for the API endpoint
            
        Returns:
            Dictionary containing the API response
        """
        endpoint = f"{api_base_url}/emit-alert"
        headers = {"Content-Type": "application/json"}
        
        try:
            logger.info(f"Emitting alert: {alert_payload.get('scenario', 'Unknown scenario')}")
            response = requests.post(endpoint, json=alert_payload, headers=headers, timeout=10)
            response.raise_for_status()
            
            response_data = response.json()
            logger.info(f"Alert emitted successfully. Status: {response_data.get('status')}, Alert ID: {response_data.get('alert_id')}")
            
            return {
                "success": True,
                "status_code": response.status_code,
                "response": response_data
            }
            
        except requests.exceptions.Timeout:
            logger.error(f"API request timed out after 10 seconds for {endpoint}")
            return {"success": False, "error": "Request Timeout"}
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Failed to connect to API at {endpoint}: {e}")
            return {"success": False, "error": f"Connection Error: {e}"}
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error emitting alert to {endpoint}: {e.response.status_code} - {e.response.text}")
            return {"success": False, "error": f"HTTP Error: {e.response.status_code} - {e.response.text}"}
        except Exception as e:
            logger.error(f"Unexpected error emitting alert: {e}")
            return {"success": False, "error": f"Unexpected Error: {e}"}
    
    def load_and_emit(self, file_path: Union[str, Path], api_base_url: str = "http://localhost:8000", 
                     emit_alerts: bool = True, user: Optional[User] = None) -> Dict[str, Any]:
        """
        Load a YAML promptbook file, validate scenarios with RBAC, and emit each alert.
        
        Args:
            file_path: Path to the YAML file
            api_base_url: Base URL for the API endpoint
            emit_alerts: Whether to actually emit alerts (False for testing)
            user: Optional user for RBAC validation
            
        Returns:
            Dictionary containing execution results and statistics
        """
        file_path = Path(file_path)
        file_name = file_path.name
        
        logger.info(f"Starting load_and_emit for file: {file_name}")
        
        result = {
            "file_name": file_name,
            "file_path": str(file_path),
            "success": False,
            "promptbook_data": None,
            "emission_results": [],
            "summary": {
                "total_scenarios": 0,
                "valid_scenarios": 0,
                "invalid_scenarios": 0,
                "rbac_denied_scenarios": 0,
                "emitted_alerts": 0,
                "failed_emissions": 0,
                "skipped_emissions": 0
            },
            "errors": []
        }
        
        try:
            # Load and parse the promptbook
            promptbook_data = self.load_promptbook(file_path, user)
            
            if promptbook_data is None:
                error_msg = f"Failed to load promptbook file: {file_path}"
                logger.error(error_msg)
                result["errors"].append(error_msg)
                return result
            
            result["promptbook_data"] = promptbook_data
            result["summary"]["total_scenarios"] = promptbook_data["total_scenarios"]
            result["summary"]["valid_scenarios"] = promptbook_data["valid_count"]
            result["summary"]["invalid_scenarios"] = promptbook_data["invalid_count"]
            result["summary"]["rbac_denied_scenarios"] = promptbook_data["rbac_denied_count"]
            
            logger.info(f"Loaded {promptbook_data['valid_count']} valid scenarios from {file_name}")
            
            # Process each valid scenario
            for scenario_name, scenario_info in promptbook_data["valid_scenarios"].items():
                if "alert_model" not in scenario_info:
                    logger.warning(f"Skipping scenario {scenario_name}: No alert model found")
                    result["summary"]["skipped_emissions"] += 1
                    continue
                
                # Convert AlertModel to dictionary for emission
                alert_payload = scenario_info["alert_model"].model_dump(mode="json")
                alert_payload["_source_file"] = file_name
                alert_payload["_scenario_name"] = scenario_name
                
                emission_result = {
                    "scenario_name": scenario_name,
                    "alert_payload": alert_payload,
                    "success": False,
                    "api_response": None,
                    "error": None
                }
                
                if emit_alerts:
                    # Emit the alert
                    api_result = self.emit_alert(alert_payload, api_base_url)
                    emission_result["api_response"] = api_result
                    
                    if api_result["success"]:
                        emission_result["success"] = True
                        result["summary"]["emitted_alerts"] += 1
                        logger.info(f"Successfully emitted alert for scenario: {scenario_name}")
                    else:
                        emission_result["error"] = api_result.get("error", "Unknown error")
                        result["summary"]["failed_emissions"] += 1
                        logger.error(f"Failed to emit alert for scenario {scenario_name}: {emission_result['error']}")
                else:
                    # Test mode - don't actually emit
                    emission_result["success"] = True
                    emission_result["api_response"] = {"success": True, "message": "Test mode - alert not emitted"}
                    result["summary"]["skipped_emissions"] += 1
                    logger.info(f"Test mode: Would emit alert for scenario: {scenario_name}")
                
                result["emission_results"].append(emission_result)
            
            # Determine overall success
            if (result["summary"]["invalid_scenarios"] == 0 and 
                result["summary"]["failed_emissions"] == 0 and
                result["summary"]["rbac_denied_scenarios"] == 0):
                result["success"] = True
                logger.info(f"Successfully processed all scenarios in {file_name}")
            else:
                logger.warning(f"Completed processing {file_name} with some issues")
            
            # Log summary
            logger.info(f"Load and emit summary for {file_name}:")
            logger.info(f"  Total scenarios: {result['summary']['total_scenarios']}")
            logger.info(f"  Valid scenarios: {result['summary']['valid_scenarios']}")
            logger.info(f"  Invalid scenarios: {result['summary']['invalid_scenarios']}")
            logger.info(f"  RBAC denied scenarios: {result['summary']['rbac_denied_scenarios']}")
            logger.info(f"  Emitted alerts: {result['summary']['emitted_alerts']}")
            logger.info(f"  Failed emissions: {result['summary']['failed_emissions']}")
            logger.info(f"  Skipped emissions: {result['summary']['skipped_emissions']}")
            
        except Exception as e:
            error_msg = f"Unexpected error in load_and_emit: {e}"
            logger.error(error_msg, exc_info=True)
            result["errors"].append(error_msg)
        
        return result


# Convenience functions
def load_promptbook_file(file_path: Union[str, Path], validate: bool = True, 
                        user: Optional[User] = None) -> Optional[Dict[str, Any]]:
    """
    Convenience function to load a single promptbook file with RBAC validation.
    
    Args:
        file_path: Path to the YAML file
        validate: Whether to validate scenarios against AlertModel
        user: Optional user for RBAC validation
        
    Returns:
        Dictionary containing parsed promptbook data, or None if loading fails
    """
    loader = PromptbookLoader(validate_on_load=validate)
    return loader.load_promptbook(file_path, user)


def get_alert_payloads_from_file(file_path: Union[str, Path], validate: bool = True, 
                                user: Optional[User] = None) -> List[Dict[str, Any]]:
    """
    Convenience function to load a promptbook file and get all valid alert payloads with RBAC validation.
    
    Args:
        file_path: Path to the YAML file
        validate: Whether to validate scenarios against AlertModel
        user: Optional user for RBAC validation
        
    Returns:
        List of valid alert payload dictionaries
    """
    loader = PromptbookLoader(validate_on_load=validate)
    promptbook_data = loader.load_promptbook(file_path, user)
    
    if promptbook_data is None:
        return []
    
    return loader.get_valid_alert_payloads()


def validate_scenario_data(scenario_data: Dict[str, Any], user: Optional[User] = None) -> Optional[AlertModel]:
    """
    Convenience function to validate a single scenario dictionary with RBAC validation.
    
    Args:
        scenario_data: Dictionary containing scenario data
        user: Optional user for RBAC validation
        
    Returns:
        AlertModel instance if valid, None if validation fails
    """
    loader = PromptbookLoader()
    return loader.validate_scenario(scenario_data, user=user)


def load_and_emit(file_path: Union[str, Path], api_base_url: str = "http://localhost:8000", 
                 emit_alerts: bool = True, user: Optional[User] = None) -> Dict[str, Any]:
    """
    Convenience function to load a YAML promptbook file, validate scenarios with RBAC, and emit each alert.
    
    Args:
        file_path: Path to the YAML file
        api_base_url: Base URL for the API endpoint
        emit_alerts: Whether to actually emit alerts (False for testing)
        user: Optional user for RBAC validation
        
    Returns:
        Dictionary containing execution results and statistics
    """
    loader = PromptbookLoader(validate_on_load=True)
    return loader.load_and_emit(file_path, api_base_url, emit_alerts, user)


# Example usage and testing
if __name__ == "__main__":
    import sys
    from pathlib import Path
    
    # Set up logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s'
    )
    
    print("=== Promptbook Loader Demo ===")
    print()
    
    # Create a sample YAML file for testing
    sample_yaml_content = """
metadata:
  name: "Sample Threat Scenarios"
  version: "1.0.0"
  description: "A collection of sample threat scenarios for testing"
  author: "Cyberange Command Center"
  created: "2024-01-01T00:00:00Z"

scenarios:
  phishing_campaign:
    scenario: "Phishing Campaign Detected"
    actor: "Unknown Threat Actor"
    technique: "Spear Phishing"
    severity: "High"
    timestamp: "2024-01-15T10:30:00Z"
    author: "admin"
    details:
      campaign_id: "PHISH-2024-001"
      target_count: 150
      success_rate: "12%"
      indicators:
        - "Suspicious email domains"
        - "Malicious attachments"
        - "Social engineering tactics"
      recommended_actions:
        - "Block identified domains"
        - "Scan affected endpoints"
        - "Conduct user awareness training"
  
  apt_infiltration:
    scenario: "APT Group Infiltration Attempt"
    actor: "APT28 (Fancy Bear)"
    technique: "Watering Hole Attack"
    severity: "Critical"
    timestamp: "2024-01-15T14:45:00Z"
    author: "editor"
    details:
      threat_group: "APT28"
      origin_country: "Russia"
      target_sector: "Government"
      attack_vector: "Compromised website"
      iocs:
        ip_addresses: ["192.168.1.100", "10.0.0.50"]
        domains: ["malicious-site.com", "fake-login.net"]
        file_hashes: ["a1b2c3d4e5f6...", "f6e5d4c3b2a1..."]
      mitre_techniques: ["T1189", "T1204.002", "T1059.001"]
      recommended_actions:
        - "Block identified IP addresses"
        - "Monitor network traffic"
        - "Update threat intelligence feeds"
  
  malware_outbreak:
    scenario: "Malware Outbreak in Network"
    actor: "Criminal Organization"
    technique: "Ransomware Deployment"
    severity: "Critical"
    timestamp: "2024-01-15T16:20:00Z"
    author: "john_doe"
    details:
      malware_family: "Ryuk"
      affected_systems: 25
      encryption_status: "Active"
      ransom_demand: "$500,000"
      attack_timeline:
        initial_infection: "2024-01-15T15:00:00Z"
        lateral_movement: "2024-01-15T15:30:00Z"
        encryption_started: "2024-01-15T16:00:00Z"
      recommended_actions:
        - "Isolate affected systems"
        - "Activate incident response plan"
        - "Contact law enforcement"
        - "Assess backup integrity"
  
  invalid_scenario:
    scenario: "This scenario is missing required fields"
    # Missing actor, severity, timestamp, details
    technique: "Some technique"
    author: "viewer"
"""
    
    # Write sample file
    sample_file = Path("sample_promptbook.yaml")
    try:
        with open(sample_file, 'w', encoding='utf-8') as f:
            f.write(sample_yaml_content)
        print(f"✅ Created sample promptbook: {sample_file}")
    except Exception as e:
        print(f"❌ Failed to create sample file: {e}")
        sys.exit(1)
    
    try:
        # Test the loader
        print("\n=== Testing PromptbookLoader ===")
        loader = PromptbookLoader(validate_on_load=True)
        
        # Load the promptbook
        print(f"\n📁 Loading promptbook: {sample_file}")
        promptbook_data = loader.load_promptbook(sample_file)
        
        if promptbook_data:
            print("✅ Promptbook loaded successfully")
            
            # Show summary
            summary = loader.get_scenario_summary()
            print(f"\n📊 Summary:")
            print(f"  Total files: {summary['total_files']}")
            print(f"  Total scenarios: {summary['total_scenarios']}")
            print(f"  Valid scenarios: {summary['valid_scenarios']}")
            print(f"  Invalid scenarios: {summary['invalid_scenarios']}")
            
            # Show metadata
            if promptbook_data.get('metadata'):
                print(f"\n📋 Metadata:")
                for key, value in promptbook_data['metadata'].items():
                    print(f"  {key}: {value}")
            
            # Show valid scenarios
            if promptbook_data['valid_scenarios']:
                print(f"\n✅ Valid Scenarios:")
                for scenario_name, scenario_info in promptbook_data['valid_scenarios'].items():
                    alert_model = scenario_info['alert_model']
                    print(f"  - {scenario_name}: {alert_model.scenario}")
                    print(f"    Actor: {alert_model.actor}")
                    print(f"    Severity: {alert_model.severity}")
                    print(f"    Technique: {alert_model.technique}")
                    print()
            
            # Show invalid scenarios
            if promptbook_data['invalid_scenarios']:
                print(f"\n❌ Invalid Scenarios:")
                for scenario_name, scenario_info in promptbook_data['invalid_scenarios'].items():
                    print(f"  - {scenario_name}: {scenario_info['error']}")
            
            # Get alert payloads
            print(f"\n📦 Getting alert payloads...")
            payloads = loader.get_valid_alert_payloads()
            print(f"Retrieved {len(payloads)} valid alert payloads")
            
            for i, payload in enumerate(payloads, 1):
                print(f"\n  Payload {i}:")
                print(f"    Source: {payload.get('_source_file')} - {payload.get('_scenario_name')}")
                print(f"    Scenario: {payload.get('scenario')}")
                print(f"    Actor: {payload.get('actor')}")
                print(f"    Severity: {payload.get('severity')}")
                print(f"    Timestamp: {payload.get('timestamp')}")
        
        else:
            print("❌ Failed to load promptbook")
        
        # Test convenience functions
        print(f"\n=== Testing Convenience Functions ===")
        
        # Test load_promptbook_file
        print(f"\n🔧 Testing load_promptbook_file...")
        promptbook_data2 = load_promptbook_file(sample_file, validate=True)
        if promptbook_data2:
            print(f"✅ Convenience function loaded {promptbook_data2['total_scenarios']} scenarios")
        
        # Test get_alert_payloads_from_file
        print(f"\n🔧 Testing get_alert_payloads_from_file...")
        payloads2 = get_alert_payloads_from_file(sample_file, validate=True)
        print(f"✅ Convenience function retrieved {len(payloads2)} payloads")
        
        # Test validate_scenario_data
        print(f"\n🔧 Testing validate_scenario_data...")
        sample_scenario = {
            'scenario': 'Test Scenario',
            'actor': 'Test Actor',
            'technique': 'Test Technique',
            'severity': 'Medium',
            'timestamp': datetime.now(timezone.utc),
            'details': {'test': 'data'}
        }
        alert_model = validate_scenario_data(sample_scenario)
        if alert_model:
            print(f"✅ Scenario validation successful: {alert_model.scenario}")
        else:
            print("❌ Scenario validation failed")
        
        # Test load_and_emit function (test mode)
        print(f"\n🔧 Testing load_and_emit function (test mode)...")
        result = load_and_emit(sample_file, emit_alerts=False)
        if result["success"]:
            print(f"✅ load_and_emit test mode successful")
            print(f"  Total scenarios: {result['summary']['total_scenarios']}")
            print(f"  Valid scenarios: {result['summary']['valid_scenarios']}")
            print(f"  Would emit alerts: {result['summary']['skipped_emissions']}")
        else:
            print(f"❌ load_and_emit test mode failed: {result.get('errors', [])}")
        
        # Test RBAC functionality
        print(f"\n🔐 Testing RBAC functionality...")
        from auth_models import user_manager
        
        # Test with different users
        test_users = ["admin", "editor", "viewer"]
        for username in test_users:
            user = user_manager.authenticate_user(username, "password123")
            if user:
                print(f"\n  Testing with user: {username} ({user.role})")
                rbac_result = load_and_emit(sample_file, emit_alerts=False, user=user)
                print(f"    Total scenarios: {rbac_result['summary']['total_scenarios']}")
                print(f"    Valid scenarios: {rbac_result['summary']['valid_scenarios']}")
                print(f"    RBAC denied: {rbac_result['summary']['rbac_denied_scenarios']}")
                print(f"    Invalid scenarios: {rbac_result['summary']['invalid_scenarios']}")
        
        # Test load_and_emit function (production mode - but API won't be available)
        print(f"\n🔧 Testing load_and_emit function (production mode - will fail gracefully)...")
        result2 = load_and_emit(sample_file, emit_alerts=True)
        print(f"  Production mode result: {'Success' if result2['success'] else 'Failed (expected - no API)'}")
        print(f"  Failed emissions: {result2['summary']['failed_emissions']}")
        print(f"  This is expected since the API server is not running")
        
    except Exception as e:
        print(f"❌ Error during testing: {e}")
        import traceback
        traceback.print_exc()
    
    finally:
        # Clean up sample file
        try:
            if sample_file.exists():
                sample_file.unlink()
                print(f"\n🧹 Cleaned up sample file: {sample_file}")
        except Exception as e:
            print(f"⚠️  Could not clean up sample file: {e}")
    
    print(f"\n🎉 Promptbook Loader demo completed!")
