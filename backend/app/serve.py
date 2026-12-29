"""Trust only the exact address assigned to the frontend on the Compose bridge."""
import os
from ipaddress import IPv4Address

import uvicorn


def proxy_address(value: str) -> str:
    address = IPv4Address(value)
    if not address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.packed[-1] != 3:
        raise ValueError("Expected a private Nginx bridge address ending in .3")
    return str(address)


if __name__ == "__main__":
    proxy = os.getenv("TRUSTED_NGINX_IP", "")
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, proxy_headers=bool(proxy),
                forwarded_allow_ips=proxy_address(proxy) if proxy else "")
