"""Refuse outbound destinations that resolve to internal addresses (loopback, link-local, metadata, private)."""
import ipaddress
import os
import socket
import urllib.parse


class InternalAddress(ValueError):
    pass


def check(url: str, allow_env: str = "MYELIN_ITSM_ALLOW_PRIVATE") -> None:
    if os.environ.get(allow_env) == "1":
        return
    host = urllib.parse.urlsplit(url).hostname
    if not host:
        raise InternalAddress("address has no host")
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, 443)}
    except socket.gaierror:
        return          # not resolvable now: the request itself will fail; only addresses that do resolve are judged
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_reserved or ip.is_unspecified or ip.is_multicast:
            raise InternalAddress(f"{host} resolves to an internal address; set {allow_env}=1 on the platform to allow "
                                  "internal destinations")
