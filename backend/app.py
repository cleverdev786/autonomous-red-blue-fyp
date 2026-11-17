"""Canonical ASGI entrypoint for the MARS application."""
from dashboard.api.console import app
from dashboard.api.console import create_console_app as create_app

__all__ = ["app", "create_app"]
