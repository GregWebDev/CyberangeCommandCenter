"""
Base plugin interface for the Cyberange Command Center.

All plugins must inherit from this base class and implement the required methods.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from models import AlertModel

class BasePlugin(ABC):
    """
    Abstract base class for all plugins.
    
    Plugins are responsible for generating AlertModel instances based on
    their specific logic and configuration.
    """
    
    def __init__(self, name: str, version: str = "1.0.0", description: str = ""):
        """
        Initialize the plugin.
        
        Args:
            name: Plugin name
            version: Plugin version
            description: Plugin description
        """
        self.name = name
        self.version = version
        self.description = description
        self.enabled = True
    
    @abstractmethod
    def generate_alert(self, **kwargs) -> AlertModel:
        """
        Generate an AlertModel instance.
        
        This method must be implemented by all plugins. It should create
        and return a properly configured AlertModel based on the plugin's
        specific logic and any provided parameters.
        
        Args:
            **kwargs: Plugin-specific parameters for alert generation
            
        Returns:
            AlertModel: A configured alert model instance
            
        Raises:
            NotImplementedError: If not implemented by subclass
        """
        pass
    
    def get_info(self) -> Dict[str, Any]:
        """
        Get plugin information.
        
        Returns:
            Dict containing plugin metadata
        """
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "enabled": self.enabled,
            "class": self.__class__.__name__
        }
    
    def enable(self):
        """Enable the plugin."""
        self.enabled = True
    
    def disable(self):
        """Disable the plugin."""
        self.enabled = False
    
    def is_enabled(self) -> bool:
        """Check if the plugin is enabled."""
        return self.enabled
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """
        Validate plugin configuration.
        
        Override this method in subclasses to implement custom validation.
        
        Args:
            config: Configuration dictionary to validate
            
        Returns:
            bool: True if configuration is valid, False otherwise
        """
        return True
    
    def configure(self, config: Dict[str, Any]) -> bool:
        """
        Configure the plugin with the provided settings.
        
        Override this method in subclasses to implement custom configuration.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            bool: True if configuration was successful, False otherwise
        """
        if not self.validate_config(config):
            return False
        
        # Store configuration for use by the plugin
        self.config = config
        return True
