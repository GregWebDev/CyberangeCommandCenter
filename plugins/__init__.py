"""
Plugin system for Cyberange Command Center.

This module provides the base plugin interface and plugin management functionality.
"""

from .base_plugin import BasePlugin
from .plugin_manager import PluginManager

__all__ = ['BasePlugin', 'PluginManager']
