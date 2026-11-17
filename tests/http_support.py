"""Small in-process ASGI client for async API tests, without lifespan effects."""
import asyncio

import httpx


def request(app, method, path, **kwargs):
    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(send())


class ASGIClient:
    """HTTP-only client; these tests do not require application lifespan effects."""

    def __init__(self, app):
        self.app = app

    def request(self, method, path, **kwargs):
        return request(self.app, method, path, **kwargs)

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)
