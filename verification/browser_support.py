"""Shared isolated Firefox startup for optional synthetic UI acceptance scripts."""

from marionette_driver.marionette import Marionette


def create_browser(output, *, port):
    return Marionette(
        port=port, bin="/usr/lib/firefox/firefox", startup_timeout=30,
        app_args=["--headless", "--remote-allow-system-access"],
        gecko_log=str(output / "firefox.log"),
        prefs={"browser.startup.page": 0, "browser.newtabpage.enabled": False},
    )
