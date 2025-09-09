"""
Plugin Manager for Cyberange Command Center.

This module provides functionality to load, manage, and execute plugins.
"""

import importlib
import os
import sys
from typing import Dict, List, Optional, Type
from .base_plugin import BasePlugin

class PluginManager:
    """
    Manages plugins for the Cyberange Command Center.
    
    This class handles loading, registration, and execution of plugins.
    """
    
    def __init__(self, plugins_directory: str = "plugins"):
        """
        Initialize the plugin manager.
        
        Args:
            plugins_directory: Directory containing plugin modules
        """
        self.plugins_directory = plugins_directory
        self._plugins: Dict[str, BasePlugin] = {}
        self._plugin_classes: Dict[str, Type[BasePlugin]] = {}
    
    def load_plugin(self, plugin_name: str) -> bool:
        """
        Load a specific plugin by name.
        
        Args:
            plugin_name: Name of the plugin module to load
            
        Returns:
            bool: True if plugin loaded successfully, False otherwise
        """
        try:
            # Import the plugin module
            module_name = f"{self.plugins_directory}.{plugin_name}"
            module = importlib.import_module(module_name)
            
            # Find plugin classes in the module
            plugin_classes = []
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type) and 
                    issubclass(attr, BasePlugin) and 
                    attr != BasePlugin):
                    plugin_classes.append(attr)
            
            if not plugin_classes:
                print(f"⚠️  No plugin classes found in {plugin_name}")
                return False
            
            # Register the first plugin class found
            plugin_class = plugin_classes[0]
            plugin_instance = plugin_class()
            
            self._plugin_classes[plugin_name] = plugin_class
            self._plugins[plugin_name] = plugin_instance
            
            print(f"✅ Loaded plugin: {plugin_instance.name} v{plugin_instance.version}")
            return True
            
        except ImportError as e:
            print(f"❌ Failed to import plugin {plugin_name}: {e}")
            return False
        except Exception as e:
            print(f"❌ Error loading plugin {plugin_name}: {e}")
            return False
    
    def load_all_plugins(self) -> int:
        """
        Load all available plugins from the plugins directory.
        
        Returns:
            int: Number of plugins successfully loaded
        """
        loaded_count = 0
        
        if not os.path.exists(self.plugins_directory):
            print(f"⚠️  Plugins directory '{self.plugins_directory}' not found")
            return 0
        
        # Get all Python files in the plugins directory
        plugin_files = [
            f[:-3] for f in os.listdir(self.plugins_directory)
            if f.endswith('.py') and f != '__init__.py'
        ]
        
        print(f"🔍 Found {len(plugin_files)} plugin files: {plugin_files}")
        
        for plugin_file in plugin_files:
            if self.load_plugin(plugin_file):
                loaded_count += 1
        
        print(f"📊 Successfully loaded {loaded_count}/{len(plugin_files)} plugins")
        return loaded_count
    
    def get_plugin(self, plugin_name: str) -> Optional[BasePlugin]:
        """
        Get a loaded plugin instance.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            BasePlugin instance or None if not found
        """
        return self._plugins.get(plugin_name)
    
    def list_plugins(self) -> List[str]:
        """
        Get list of loaded plugin names.
        
        Returns:
            List of plugin names
        """
        return list(self._plugins.keys())
    
    def get_plugin_info(self, plugin_name: str) -> Optional[Dict]:
        """
        Get information about a plugin.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            Plugin information dictionary or None if not found
        """
        plugin = self._plugins.get(plugin_name)
        if plugin:
            return plugin.get_info()
        return None
    
    def execute_plugin(self, plugin_name: str, **kwargs) -> Optional[object]:
        """
        Execute a plugin's generate_alert method.
        
        Args:
            plugin_name: Name of the plugin to execute
            **kwargs: Arguments to pass to the plugin
            
        Returns:
            Plugin output (AlertModel) or None if execution failed
        """
        plugin = self._plugins.get(plugin_name)
        if not plugin:
            print(f"❌ Plugin '{plugin_name}' not found")
            return None
        
        if not plugin.is_enabled():
            print(f"⚠️  Plugin '{plugin_name}' is disabled")
            return None
        
        try:
            return plugin.generate_alert(**kwargs)
        except Exception as e:
            print(f"❌ Error executing plugin '{plugin_name}': {e}")
            return None
    
    def enable_plugin(self, plugin_name: str) -> bool:
        """
        Enable a plugin.
        
        Args:
            plugin_name: Name of the plugin to enable
            
        Returns:
            bool: True if plugin was enabled, False if not found
        """
        plugin = self._plugins.get(plugin_name)
        if plugin:
            plugin.enable()
            return True
        return False
    
    def disable_plugin(self, plugin_name: str) -> bool:
        """
        Disable a plugin.
        
        Args:
            plugin_name: Name of the plugin to disable
            
        Returns:
            bool: True if plugin was disabled, False if not found
        """
        plugin = self._plugins.get(plugin_name)
        if plugin:
            plugin.disable()
            return True
        return False
    
    def configure_plugin(self, plugin_name: str, config: Dict) -> bool:
        """
        Configure a plugin with new settings.
        
        Args:
            plugin_name: Name of the plugin to configure
            config: Configuration dictionary
            
        Returns:
            bool: True if configuration was successful, False otherwise
        """
        plugin = self._plugins.get(plugin_name)
        if plugin:
            return plugin.configure(config)
        return False
    
    def reload_plugin(self, plugin_name: str) -> bool:
        """
        Reload a plugin.
        
        Args:
            plugin_name: Name of the plugin to reload
            
        Returns:
            bool: True if plugin was reloaded successfully, False otherwise
        """
        # Remove the plugin
        if plugin_name in self._plugins:
            del self._plugins[plugin_name]
        if plugin_name in self._plugin_classes:
            del self._plugin_classes[plugin_name]
        
        # Reload the module
        module_name = f"{self.plugins_directory}.{plugin_name}"
        if module_name in sys.modules:
            importlib.reload(sys.modules[module_name])
        
        # Load the plugin again
        return self.load_plugin(plugin_name)
    
    def get_status(self) -> Dict:
        """
        Get status of all plugins.
        
        Returns:
            Dictionary with plugin status information
        """
        status = {
            "total_plugins": len(self._plugins),
            "enabled_plugins": sum(1 for p in self._plugins.values() if p.is_enabled()),
            "disabled_plugins": sum(1 for p in self._plugins.values() if not p.is_enabled()),
            "plugins": {}
        }
        
        for name, plugin in self._plugins.items():
            status["plugins"][name] = {
                "name": plugin.name,
                "version": plugin.version,
                "enabled": plugin.is_enabled(),
                "description": plugin.description
            }
        
        return status
