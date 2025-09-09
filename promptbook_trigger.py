"""
Promptbook Trigger Module for Cyberange Command Center.

This module reads YAML promptbook files, extracts scenario metadata,
and emits alerts using the scenario mapper and plugin system.
"""

import yaml
import os
from typing import Dict, List, Any, Optional, Union
from datetime import datetime, timezone
from pathlib import Path
from scenario_mapper import ScenarioMapper, get_scenario
from plugins import PluginManager
import requests
import json
from logging_config import get_logger, log_promptbook_processing, log_plugin_operation

class PromptbookTrigger:
    """
    Handles reading YAML promptbook files and triggering alerts based on scenario metadata.
    """
    
    def __init__(self, api_endpoint: str = "http://localhost:8000/emit-alert"):
        """
        Initialize the promptbook trigger.
        
        Args:
            api_endpoint: API endpoint for sending alerts
        """
        self.api_endpoint = api_endpoint
        self.scenario_mapper = ScenarioMapper()
        self.plugin_manager = PluginManager()
        self.plugin_manager.load_all_plugins()
        
        # Initialize loggers
        self.promptbook_logger = get_logger("promptbook")
        self.plugin_logger = get_logger("plugins")
        self.api_logger = get_logger("api")
    
    def load_promptbook(self, file_path: str) -> Dict[str, Any]:
        """
        Load and parse a YAML promptbook file.
        
        Args:
            file_path: Path to the YAML promptbook file
            
        Returns:
            Dict containing the parsed promptbook data
            
        Raises:
            FileNotFoundError: If the file doesn't exist
            yaml.YAMLError: If the YAML is invalid
        """
        self.promptbook_logger.info(
            f"Loading promptbook file: {file_path}",
            extra={'file_path': file_path, 'operation': 'load_promptbook'}
        )
        
        if not os.path.exists(file_path):
            self.promptbook_logger.error(
                f"Promptbook file not found: {file_path}",
                extra={'file_path': file_path, 'error_type': 'file_not_found'}
            )
            raise FileNotFoundError(f"Promptbook file not found: {file_path}")
        
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                promptbook_data = yaml.safe_load(file)
            
            # Validate basic structure
            if not isinstance(promptbook_data, dict):
                self.promptbook_logger.error(
                    f"Invalid promptbook structure: not a dictionary",
                    extra={'file_path': file_path, 'error_type': 'invalid_structure'}
                )
                raise ValueError("Promptbook must be a YAML dictionary")
            
            self.promptbook_logger.info(
                f"Successfully loaded promptbook: {file_path}",
                extra={'file_path': file_path, 'operation': 'load_promptbook', 'success': True}
            )
            
            return promptbook_data
            
        except yaml.YAMLError as e:
            self.promptbook_logger.error(
                f"YAML parsing error in promptbook file: {e}",
                extra={'file_path': file_path, 'error_type': 'yaml_error', 'error_details': str(e)}
            )
            raise yaml.YAMLError(f"Invalid YAML in promptbook file: {e}")
    
    def extract_scenario_metadata(self, promptbook_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract scenario metadata from promptbook data.
        
        Args:
            promptbook_data: Parsed promptbook data
            
        Returns:
            List of scenario metadata dictionaries
        """
        scenarios = []
        
        # Handle different promptbook structures
        if 'scenarios' in promptbook_data:
            # Direct scenarios list
            scenarios_data = promptbook_data['scenarios']
        elif 'promptbook' in promptbook_data and 'scenarios' in promptbook_data['promptbook']:
            # Nested under promptbook key
            scenarios_data = promptbook_data['promptbook']['scenarios']
        else:
            # Assume the entire data is scenarios
            scenarios_data = promptbook_data
        
        if not isinstance(scenarios_data, list):
            scenarios_data = [scenarios_data]
        
        for scenario_data in scenarios_data:
            if isinstance(scenario_data, dict):
                metadata = self._extract_single_scenario_metadata(scenario_data)
                if metadata:
                    scenarios.append(metadata)
        
        return scenarios
    
    def _extract_single_scenario_metadata(self, scenario_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Extract metadata from a single scenario.
        
        Args:
            scenario_data: Single scenario data dictionary
            
        Returns:
            Scenario metadata dictionary or None if invalid
        """
        try:
            metadata = {
                'name': scenario_data.get('name', ''),
                'description': scenario_data.get('description', ''),
                'scenario_type': scenario_data.get('scenario_type', ''),
                'severity': scenario_data.get('severity', 'Medium'),
                'actor': scenario_data.get('actor', ''),
                'technique': scenario_data.get('technique', ''),
                'tags': scenario_data.get('tags', []),
                'metadata': scenario_data.get('metadata', {}),
                'custom_details': scenario_data.get('custom_details', {}),
                'plugin_name': scenario_data.get('plugin_name', ''),
                'plugin_params': scenario_data.get('plugin_params', {}),
                'enabled': scenario_data.get('enabled', True),
                'schedule': scenario_data.get('schedule', {}),
                'conditions': scenario_data.get('conditions', {})
            }
            
            # Validate required fields
            if not metadata['name']:
                print(f"⚠️  Skipping scenario without name: {scenario_data}")
                return None
            
            return metadata
            
        except Exception as e:
            print(f"⚠️  Error extracting scenario metadata: {e}")
            return None
    
    def generate_alert_from_metadata(self, metadata: Dict[str, Any]) -> Optional[object]:
        """
        Generate an AlertModel from scenario metadata.
        
        Args:
            metadata: Scenario metadata dictionary
            
        Returns:
            AlertModel instance or None if generation failed
        """
        scenario_name = metadata.get('name', 'Unknown')
        
        self.promptbook_logger.info(
            f"Generating alert from metadata: {scenario_name}",
            extra={
                'scenario_name': scenario_name,
                'operation': 'generate_alert',
                'method': 'unknown'
            }
        )
        
        try:
            # Method 1: Use plugin if specified
            if metadata.get('plugin_name'):
                plugin_name = metadata['plugin_name']
                plugin_params = metadata.get('plugin_params', {})
                
                self.promptbook_logger.info(
                    f"Using plugin method for scenario: {scenario_name}",
                    extra={
                        'scenario_name': scenario_name,
                        'plugin_name': plugin_name,
                        'operation': 'generate_alert',
                        'method': 'plugin'
                    }
                )
                
                alert = self.plugin_manager.execute_plugin(plugin_name, **plugin_params)
                if alert:
                    # Override with metadata if provided
                    if metadata.get('severity'):
                        alert.severity = metadata['severity']
                    if metadata.get('actor'):
                        alert.actor = metadata['actor']
                    if metadata.get('technique'):
                        alert.technique = metadata['technique']
                    
                    # Merge custom details
                    if metadata.get('custom_details'):
                        alert.details.update(metadata['custom_details'])
                    
                    self.promptbook_logger.info(
                        f"Successfully generated alert using plugin: {scenario_name}",
                        extra={
                            'scenario_name': scenario_name,
                            'plugin_name': plugin_name,
                            'alert_scenario': alert.scenario,
                            'alert_severity': alert.severity,
                            'operation': 'generate_alert',
                            'method': 'plugin',
                            'success': True
                        }
                    )
                    
                    return alert
                else:
                    self.promptbook_logger.error(
                        f"Plugin failed to generate alert: {scenario_name}",
                        extra={
                            'scenario_name': scenario_name,
                            'plugin_name': plugin_name,
                            'operation': 'generate_alert',
                            'method': 'plugin',
                            'error_type': 'plugin_execution_failed'
                        }
                    )
            
            # Method 2: Use scenario mapper if scenario_type is specified
            elif metadata.get('scenario_type'):
                scenario_type = metadata['scenario_type']
                custom_details = metadata.get('custom_details', {})
                
                self.promptbook_logger.info(
                    f"Using scenario mapper method for scenario: {scenario_name}",
                    extra={
                        'scenario_name': scenario_name,
                        'scenario_type': scenario_type,
                        'operation': 'generate_alert',
                        'method': 'scenario_mapper'
                    }
                )
                
                # Add metadata to custom details
                custom_details.update({
                    'promptbook_name': metadata.get('name', ''),
                    'promptbook_description': metadata.get('description', ''),
                    'promptbook_tags': metadata.get('tags', []),
                    'promptbook_metadata': metadata.get('metadata', {})
                })
                
                alert = get_scenario(scenario_type, custom_details)
                
                # Override fields if specified in metadata
                if metadata.get('severity'):
                    alert.severity = metadata['severity']
                if metadata.get('actor'):
                    alert.actor = metadata['actor']
                if metadata.get('technique'):
                    alert.technique = metadata['technique']
                
                self.promptbook_logger.info(
                    f"Successfully generated alert using scenario mapper: {scenario_name}",
                    extra={
                        'scenario_name': scenario_name,
                        'scenario_type': scenario_type,
                        'alert_scenario': alert.scenario,
                        'alert_severity': alert.severity,
                        'operation': 'generate_alert',
                        'method': 'scenario_mapper',
                        'success': True
                    }
                )
                
                return alert
            
            # Method 3: Create custom alert from metadata
            else:
                from models import AlertModel
                
                self.promptbook_logger.info(
                    f"Using custom alert method for scenario: {scenario_name}",
                    extra={
                        'scenario_name': scenario_name,
                        'operation': 'generate_alert',
                        'method': 'custom'
                    }
                )
                
                # Build details from metadata
                details = metadata.get('custom_details', {})
                details.update({
                    'promptbook_name': metadata.get('name', ''),
                    'promptbook_description': metadata.get('description', ''),
                    'promptbook_tags': metadata.get('tags', []),
                    'promptbook_metadata': metadata.get('metadata', {}),
                    'generated_from': 'promptbook_trigger'
                })
                
                alert = AlertModel(
                    scenario=metadata.get('name', 'Custom Scenario'),
                    actor=metadata.get('actor', 'unknown@system.local'),
                    technique=metadata.get('technique', 'Custom Technique'),
                    severity=metadata.get('severity', 'Medium'),
                    timestamp=datetime.now(timezone.utc),
                    details=details
                )
                
                self.promptbook_logger.info(
                    f"Successfully generated custom alert: {scenario_name}",
                    extra={
                        'scenario_name': scenario_name,
                        'alert_scenario': alert.scenario,
                        'alert_severity': alert.severity,
                        'operation': 'generate_alert',
                        'method': 'custom',
                        'success': True
                    }
                )
                
                return alert
        
        except Exception as e:
            self.promptbook_logger.error(
                f"Error generating alert from metadata: {scenario_name} - {e}",
                extra={
                    'scenario_name': scenario_name,
                    'operation': 'generate_alert',
                    'error_type': 'generation_failed',
                    'error_details': str(e)
                },
                exc_info=True
            )
            return None
    
    def send_alert_to_api(self, alert) -> bool:
        """
        Send an alert to the API endpoint.
        
        Args:
            alert: AlertModel instance
            
        Returns:
            bool: True if sent successfully, False otherwise
        """
        try:
            # Use model_dump with mode='json' to handle datetime serialization
            alert_data = alert.model_dump(mode='json')
            
            response = requests.post(
                self.api_endpoint,
                json=alert_data,
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                print(f"✅ Alert sent successfully: {result.get('alert_id')}")
                return True
            else:
                print(f"❌ Failed to send alert: {response.status_code} - {response.text}")
                return False
                
        except Exception as e:
            print(f"❌ Error sending alert to API: {e}")
            return False
    
    def process_promptbook(self, file_path: str, send_to_api: bool = True) -> Dict[str, Any]:
        """
        Process a complete promptbook file and generate/send alerts.
        
        Args:
            file_path: Path to the YAML promptbook file
            send_to_api: Whether to send alerts to the API
            
        Returns:
            Dict with processing results
        """
        results = {
            'file_path': file_path,
            'scenarios_processed': 0,
            'alerts_generated': 0,
            'alerts_sent': 0,
            'errors': [],
            'scenario_results': []
        }
        
        self.promptbook_logger.info(
            f"Starting promptbook processing: {file_path}",
            extra={
                'file_path': file_path,
                'send_to_api': send_to_api,
                'operation': 'process_promptbook'
            }
        )
        
        try:
            # Load promptbook
            promptbook_data = self.load_promptbook(file_path)
            
            # Extract scenario metadata
            scenarios = self.extract_scenario_metadata(promptbook_data)
            results['scenarios_processed'] = len(scenarios)
            
            self.promptbook_logger.info(
                f"Extracted {len(scenarios)} scenarios from promptbook",
                extra={
                    'file_path': file_path,
                    'scenarios_count': len(scenarios),
                    'operation': 'extract_scenarios'
                }
            )
            
            # Process each scenario
            for i, metadata in enumerate(scenarios, 1):
                scenario_name = metadata.get('name', 'Unnamed')
                
                self.promptbook_logger.info(
                    f"Processing scenario {i}/{len(scenarios)}: {scenario_name}",
                    extra={
                        'file_path': file_path,
                        'scenario_name': scenario_name,
                        'scenario_index': i,
                        'total_scenarios': len(scenarios),
                        'operation': 'process_scenario'
                    }
                )
                
                scenario_result = {
                    'name': scenario_name,
                    'success': False,
                    'alert_id': None,
                    'error': None
                }
                
                try:
                    # Check if scenario is enabled
                    if not metadata.get('enabled', True):
                        self.promptbook_logger.info(
                            f"Scenario disabled, skipping: {scenario_name}",
                            extra={
                                'file_path': file_path,
                                'scenario_name': scenario_name,
                                'operation': 'skip_disabled_scenario'
                            }
                        )
                        scenario_result['error'] = 'Scenario disabled'
                        results['scenario_results'].append(scenario_result)
                        continue
                    
                    # Generate alert
                    alert = self.generate_alert_from_metadata(metadata)
                    if not alert:
                        self.promptbook_logger.error(
                            f"Failed to generate alert for scenario: {scenario_name}",
                            extra={
                                'file_path': file_path,
                                'scenario_name': scenario_name,
                                'operation': 'generate_alert',
                                'error_type': 'generation_failed'
                            }
                        )
                        scenario_result['error'] = 'Failed to generate alert'
                        results['scenario_results'].append(scenario_result)
                        continue
                    
                    results['alerts_generated'] += 1
                    
                    self.promptbook_logger.info(
                        f"Alert generated successfully: {scenario_name}",
                        extra={
                            'file_path': file_path,
                            'scenario_name': scenario_name,
                            'alert_scenario': alert.scenario,
                            'alert_severity': alert.severity,
                            'operation': 'generate_alert',
                            'success': True
                        }
                    )
                    
                    # Send to API if requested
                    if send_to_api:
                        if self.send_alert_to_api(alert):
                            results['alerts_sent'] += 1
                            scenario_result['success'] = True
                            scenario_result['alert_id'] = 'sent_to_api'
                            
                            self.promptbook_logger.info(
                                f"Alert sent to API successfully: {scenario_name}",
                                extra={
                                    'file_path': file_path,
                                    'scenario_name': scenario_name,
                                    'alert_scenario': alert.scenario,
                                    'operation': 'send_to_api',
                                    'success': True
                                }
                            )
                        else:
                            scenario_result['error'] = 'Failed to send to API'
                            self.promptbook_logger.error(
                                f"Failed to send alert to API: {scenario_name}",
                                extra={
                                    'file_path': file_path,
                                    'scenario_name': scenario_name,
                                    'operation': 'send_to_api',
                                    'error_type': 'api_send_failed'
                                }
                            )
                    else:
                        scenario_result['success'] = True
                        scenario_result['alert_id'] = 'generated_only'
                        
                        self.promptbook_logger.info(
                            f"Alert generated only (not sent to API): {scenario_name}",
                            extra={
                                'file_path': file_path,
                                'scenario_name': scenario_name,
                                'operation': 'generate_only',
                                'success': True
                            }
                        )
                    
                except Exception as e:
                    error_msg = f"Error processing scenario: {e}"
                    self.promptbook_logger.error(
                        f"Error processing scenario: {scenario_name} - {e}",
                        extra={
                            'file_path': file_path,
                            'scenario_name': scenario_name,
                            'operation': 'process_scenario',
                            'error_type': 'processing_error',
                            'error_details': str(e)
                        },
                        exc_info=True
                    )
                    scenario_result['error'] = error_msg
                    results['errors'].append(error_msg)
                
                results['scenario_results'].append(scenario_result)
        
        except Exception as e:
            error_msg = f"Error processing promptbook: {e}"
            self.promptbook_logger.error(
                f"Error processing promptbook: {file_path} - {e}",
                extra={
                    'file_path': file_path,
                    'operation': 'process_promptbook',
                    'error_type': 'promptbook_error',
                    'error_details': str(e)
                },
                exc_info=True
            )
            results['errors'].append(error_msg)
        
        # Log final processing results
        log_promptbook_processing(
            self.promptbook_logger,
            file_path,
            results['scenarios_processed'],
            results['alerts_generated'],
            results['errors']
        )
        
        return results
    
    def list_available_scenarios(self) -> List[str]:
        """Get list of available scenarios from scenario mapper."""
        return self.scenario_mapper.list_scenarios()
    
    def list_available_plugins(self) -> List[str]:
        """Get list of available plugins."""
        return self.plugin_manager.list_plugins()
