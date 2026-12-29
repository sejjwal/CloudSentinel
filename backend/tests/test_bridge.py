import asyncio

import pytest
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.serve import proxy_address


@pytest.mark.parametrize("ip", ["*", "10.42.0.0/24", "10.42.0.3,10.42.0.2", "127.0.0.3", "8.8.8.3"])
def test_only_single_private_proxy(ip):
    with pytest.raises(ValueError):
        proxy_address(ip)


def test_forwarded_client_ip_only_from_configured_proxy():
    async def client(scope, receive, send):
        return scope["client"][0]

    middleware = ProxyHeadersMiddleware(client, trusted_hosts=proxy_address("10.42.0.3"))
    for source, expected in [("10.42.0.3", "192.0.2.5"), ("10.42.0.2", "10.42.0.2")]:
        scope = {"type": "http", "client": (source, 1234),
                 "headers": [(b"x-forwarded-for", b"192.0.2.5")]}
        assert asyncio.run(middleware(scope, None, None)) == expected
