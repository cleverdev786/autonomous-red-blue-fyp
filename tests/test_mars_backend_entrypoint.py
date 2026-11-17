"""Canonical backend entrypoint reuses the one application factory."""
def test_backend_entrypoint():
    from backend.app import app, create_app
    from dashboard.api.console import app as existing
    from dashboard.api.console import create_console_app
    assert app is existing
    assert create_app is create_console_app
