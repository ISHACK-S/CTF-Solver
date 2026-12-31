"""Session-scoped, bounded web and TCP capabilities for authorized CTF targets."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import uuid
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit


MAX_HTTP_BODY = 256 * 1024
MAX_HTTP_RESPONSE = 1024 * 1024
MAX_TCP_BUFFER = 256 * 1024
MAX_PAGE_TEXT = 40_000
_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
_LOCAL_TARGET_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))


class ScopeError(ValueError):
    """A target or operation is outside the session's explicit authorization."""


@dataclass(frozen=True)
class TargetScope:
    hosts: tuple[str, ...]
    ports: tuple[int, ...]
    protocols: tuple[str, ...]
    browser: bool = False
    http: bool = False
    tcp: bool = False
    active_testing: bool = False
    allow_local_targets: bool = False
    nmap_addresses: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @classmethod
    def parse(cls, value: object) -> "TargetScope":
        if not isinstance(value, dict):
            raise ValueError("scope must be an object")
        hosts, ports, protocols = value.get("hosts"), value.get("ports"), value.get("protocols")
        if (not isinstance(hosts, list) or not 1 <= len(hosts) <= 32
                or any(not isinstance(h, str) or not _valid_host(h) for h in hosts)):
            raise ValueError("hosts must be a list of 1 to 32 hostnames or IP addresses")
        if (not isinstance(ports, list) or not ports or len(ports) > 64
                or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)):
            raise ValueError("ports must be a non-empty list of valid ports")
        if (not isinstance(protocols, list) or not protocols
                or any(p not in {"http", "https", "tcp", "udp", "tls", "ws", "wss"} for p in protocols)):
            raise ValueError("protocols may contain only http, https, tcp, udp, tls, ws, wss")
        flags = {}
        for name in ("browser", "http", "tcp", "active_testing", "allow_local_targets"):
            flag = value.get(name, False)
            if type(flag) is not bool:
                raise ValueError(f"{name} must be a boolean")
            flags[name] = flag
        normalized_hosts = tuple(sorted({_normalize_scope_host(host) for host in hosts}))
        bindings_value = value.get("nmap_addresses", {})
        if not isinstance(bindings_value, dict):
            raise ValueError("nmap_addresses must be an object")
        bindings = []
        total_addresses = 0
        for host, addresses in bindings_value.items():
            normalized_host = _normalize_scope_host(host) if isinstance(host, str) else ""
            if normalized_host not in normalized_hosts or not isinstance(addresses, list) or not addresses:
                raise ValueError("nmap DNS bindings must belong to an authorized host")
            normalized_addresses = tuple(sorted({_normalize_ip_address(address) for address in addresses}))
            total_addresses += len(normalized_addresses)
            if len(normalized_addresses) > 64 or total_addresses > 64:
                raise ValueError("Nmap DNS bindings exceed the address limit")
            bindings.append((normalized_host, normalized_addresses))
        return cls(normalized_hosts, tuple(sorted(set(ports))),
                   tuple(sorted(set(protocols))), nmap_addresses=tuple(sorted(bindings)), **flags)

    def public_dict(self) -> dict[str, Any]:
        return {"hosts": list(self.hosts), "ports": list(self.ports), "protocols": list(self.protocols),
                "browser": self.browser, "http": self.http, "tcp": self.tcp,
                "active_testing": self.active_testing, "allow_local_targets": self.allow_local_targets,
                "nmap_addresses": {host: list(addresses) for host, addresses in self.nmap_addresses}}

    @classmethod
    def coerce(cls, value: object) -> "TargetScope":
        if isinstance(value, cls):
            return value
        return cls.parse(value)

    def validate_url(self, url: str, capability: str) -> tuple[str, int, str]:
        if capability not in {"browser", "http"} or not getattr(self, capability):
            raise ScopeError(f"{capability} access is not enabled for this session")
        if not isinstance(url, str) or len(url) > 4096:
            raise ScopeError("URL is invalid or too long")
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        allowed_schemes = {"http", "https"} if capability == "http" else {"http", "https", "ws", "wss"}
        if scheme not in allowed_schemes or scheme not in self.protocols:
            raise ScopeError("URL protocol is not authorized")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeError("URL user information is not allowed")
        if host not in self.hosts:
            raise ScopeError("host is not in the session's authorized target scope")
        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in self.ports:
            raise ScopeError("port is not in the session's authorized target scope")
        _validate_resolved_host(host, self.allow_local_targets)
        return scheme, port, host

    def validate_url_pinned(self, url: str, capability: str) -> tuple[str, int, str, list[str]]:
        scheme, port, host = self.validate_url(url, capability)
        addresses = _validate_resolved_host(host, self.allow_local_targets)
        return scheme, port, host, addresses

    def validate_websocket_url(self, url: str) -> tuple[str, int, str]:
        if not self.browser:
            raise ScopeError("browser access is not enabled for this session")
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".").strip("[]")
        if scheme not in {"ws", "wss"} or scheme not in self.protocols:
            raise ScopeError("WebSocket protocol is not authorized")
        if parsed.username is not None or parsed.password is not None or host not in self.hosts:
            raise ScopeError("WebSocket host is not in the authorized target scope")
        port = parsed.port or (443 if scheme == "wss" else 80)
        if port not in self.ports:
            raise ScopeError("WebSocket port is not in the authorized target scope")
        _validate_resolved_host(host, self.allow_local_targets)
        return scheme, port, host

    def validate_tcp(self, host: str, port: int, tls: bool = False) -> tuple[str, int]:
        if not self.tcp:
            raise ScopeError("interactive TCP access is not enabled for this session")
        host = host.lower().rstrip(".") if isinstance(host, str) else ""
        protocol = "tls" if tls else "tcp"
        if protocol not in self.protocols:
            raise ScopeError(f"{protocol} protocol is not authorized")
        if host not in self.hosts or type(port) is not int or port not in self.ports:
            raise ScopeError("host or port is not in the session's authorized target scope")
        addresses = _validate_resolved_host(host, self.allow_local_targets)
        return addresses[0], port

    def with_nmap_bindings(self) -> "TargetScope":
        bindings = []
        total_addresses = 0
        for host in self.hosts:
            addresses = _resolve_host_addresses(host)
            _validate_target_addresses(addresses, self.allow_local_targets)
            total_addresses += len(addresses)
            if total_addresses > 64:
                raise ScopeError("authorized Nmap scope resolves to too many addresses")
            bindings.append((host, tuple(addresses)))
        return replace(self, nmap_addresses=tuple(sorted(bindings)))

    def authorize_nmap_target(self, target: object, ports: object,
                              scan_type: object = "-sV") -> tuple[list[str], str]:
        if not isinstance(target, str) or not _valid_host(target) or target.startswith("-"):
            raise ScopeError("Nmap target must be one unambiguous hostname or IP address")
        if not isinstance(scan_type, str) or scan_type not in {"-sV", "-sT", "-sU", "-sS", "-sn"}:
            raise ScopeError("unsupported Nmap scan type")
        transport = "udp" if scan_type == "-sU" else "tcp"
        if transport not in self.protocols:
            raise ScopeError(f"{transport.upper()} scanning is not in the session's authorized protocol scope")
        requested_ports = _parse_authorized_nmap_ports(ports, self.ports)
        bindings = dict(self.nmap_addresses)
        for host in self.hosts:
            try:
                address = _normalize_ip_address(host)
            except ValueError:
                continue
            bindings.setdefault(host, (address,))

        try:
            address = _normalize_ip_address(target)
        except ValueError:
            host = _normalize_scope_host(target)
            if host not in self.hosts:
                raise ScopeError("hostname is not in the session's authorized target scope")
            pinned = bindings.get(host)
            if not pinned:
                raise ScopeError("hostname has no pinned DNS authorization; reauthorize the target scope")
            current = _resolve_host_addresses(host)
            _validate_target_addresses(current, self.allow_local_targets)
            if set(current) != set(pinned):
                raise ScopeError("hostname DNS answers changed since authorization; reauthorize the target scope")
            addresses = list(pinned)
        else:
            addresses = [address]
            literal_addresses = set()
            for host in self.hosts:
                try:
                    literal_addresses.add(_normalize_ip_address(host))
                except ValueError:
                    continue
            if address not in literal_addresses:
                matched_hostname = False
                for host, pinned in bindings.items():
                    if address not in pinned:
                        continue
                    current = _resolve_host_addresses(host)
                    _validate_target_addresses(current, self.allow_local_targets)
                    if set(current) != set(pinned):
                        raise ScopeError("hostname DNS answers changed since authorization; reauthorize the target scope")
                    matched_hostname = True
                if not matched_hostname:
                    raise ScopeError("IP address is not in the session's authorized target scope")

        _validate_target_addresses(addresses, self.allow_local_targets)
        families = {ipaddress.ip_address(value).version for value in addresses}
        if len(families) != 1:
            raise ScopeError("mixed IPv4 and IPv6 DNS answers are ambiguous for Nmap")
        return addresses, requested_ports


def _normalize_scope_host(host: str) -> str:
    value = host.strip("[]").rstrip(".").lower()
    try:
        return _normalize_ip_address(value)
    except ValueError:
        return value


def _normalize_ip_address(value: object) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("IP address is invalid")
    address = ipaddress.ip_address(value.strip("[]"))
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _valid_host(host: str) -> bool:
    if not host or len(host) > 253 or any(c.isspace() for c in host) or any(c in host for c in "/\\@#%"):
        return False
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")
                and host.count("[") == 1 and host.count("]") == 1):
            return False
        try:
            return isinstance(ipaddress.ip_address(host[1:-1]), ipaddress.IPv6Address)
        except ValueError:
            return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        if re.fullmatch(r"[0-9.-]+", host):
            return False
        return bool(re.fullmatch(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*\.?", host))


def _validate_resolved_host(host: str, allow_local: bool) -> list[str]:
    addresses = _resolve_host_addresses(host)
    _validate_target_addresses(addresses, allow_local)
    return addresses


def _resolve_host_addresses(host: str) -> list[str]:
    try:
        addresses = [_normalize_ip_address(host)]
    except ValueError:
        try:
            addresses = sorted({_normalize_ip_address(item[4][0])
                                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
        except (OSError, IndexError, TypeError, ValueError) as error:
            raise ScopeError(f"target DNS resolution failed: {error.__class__.__name__}") from error
    if not addresses:
        raise ScopeError("target resolved to no addresses")
    if len(addresses) > 64:
        raise ScopeError("target resolved to too many addresses")
    return addresses


def _validate_target_addresses(addresses: list[str], allow_local: bool) -> None:
    for value in addresses:
        address = ipaddress.ip_address(_normalize_ip_address(value))
        if address.is_link_local or address.is_multicast or address.is_unspecified:
            raise ScopeError("link-local, multicast, and unspecified targets are blocked")
        if address.is_loopback and not allow_local:
            raise ScopeError("loopback targets require explicit local-target authorization")
        if address.is_private and not allow_local:
            raise ScopeError("private targets require explicit local-target authorization")
        if not address.is_global and not (allow_local and _is_explicit_local_address(address)):
            raise ScopeError("reserved targets are blocked")


def _is_explicit_local_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return address.is_loopback or any(
        address.version == network.version and address in network
        for network in _LOCAL_TARGET_NETWORKS
    )


def _parse_authorized_nmap_ports(ports: object, authorized_ports: tuple[int, ...]) -> str:
    if not isinstance(ports, str) or not ports or len(ports) > 1024:
        raise ScopeError("Nmap requires an explicit non-empty list of authorized ports")
    if not re.fullmatch(r"[0-9,-]+", ports):
        raise ScopeError("Nmap ports must be a comma-separated list of valid ports or ranges")
    requested: set[int] = set()
    for item in ports.split(","):
        if not item or item.count("-") > 1:
            raise ScopeError("Nmap port specification is malformed")
        bounds = item.split("-")
        try:
            start = int(bounds[0])
            end = int(bounds[-1])
        except ValueError as error:
            raise ScopeError("Nmap port specification is malformed") from error
        if not 1 <= start <= 65535 or not 1 <= end <= 65535 or start > end:
            raise ScopeError("Nmap port ranges must be ascending and between 1 and 65535")
        if end - start + 1 > len(authorized_ports) or len(requested) + end - start + 1 > len(authorized_ports):
            raise ScopeError("requested Nmap ports exceed the authorized port set")
        values = set(range(start, end + 1))
        if requested.intersection(values):
            raise ScopeError("Nmap port specification contains duplicate ports")
        requested.update(values)
    if not requested.issubset(set(authorized_ports)):
        raise ScopeError("requested Nmap port is not in the session's authorized port scope")
    return ",".join(str(port) for port in sorted(requested))


class SessionRateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0):
        self.max_requests, self.window_seconds = max_requests, window_seconds
        self._times: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, session_id: str) -> None:
        now = time.monotonic()
        with self._lock:
            current = [t for t in self._times.get(session_id, []) if now - t < self.window_seconds]
            if len(current) >= self.max_requests:
                raise ScopeError("session request rate limit exceeded (60 requests per minute)")
            current.append(now)
            self._times[session_id] = current

    def clear(self, session_id: str) -> None:
        with self._lock:
            self._times.pop(session_id, None)

    def clear_orphans(self, live_sessions: set[str]) -> None:
        with self._lock:
            for session_id in set(self._times) - live_sessions:
                self._times.pop(session_id, None)


class TcpSessionManager:
    """Bounded native socket interactions; sockets are keyed to one challenge session."""
    def __init__(self):
        self._items: dict[str, tuple[str, socket.socket, bool, bytearray, list[float]]] = {}
        self._lock = threading.RLock()

    def connect(self, challenge_session: str, scope: TargetScope, host: str, port: int,
                tls: bool = False, timeout: float = 5.0) -> dict[str, Any]:
        if type(timeout) not in {int, float} or not .2 <= timeout <= 15:
            raise ValueError("timeout must be from 0.2 to 15 seconds")
        if type(tls) is not bool: raise ValueError("tls must be a boolean")
        address, port = scope.validate_tcp(host, port, tls)
        with self._lock:
            if sum(1 for item in self._items.values() if item[0] == challenge_session) >= 16:
                raise ValueError("session TCP connection limit exceeded (16 active sessions)")
        raw = socket.create_connection((address, port), timeout=float(timeout))
        if tls:
            raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        raw.settimeout(.2)
        tcp_id = str(uuid.uuid4())
        with self._lock:
            self._items[tcp_id] = (challenge_session, raw, tls, bytearray(), [time.monotonic()])
        result = self.receive(challenge_session, tcp_id, timeout=1.0)
        return {"success": True, "status": "connected", "tcp_session_id": tcp_id, "backend": "python_socket", "initial_data": result.get("data", ""), "initial_hex": result.get("hex", "")}

    def send(self, challenge_session: str, tcp_id: str, *, text: str | None = None,
             hex_data: str | None = None) -> dict[str, Any]:
        item = self._get(challenge_session, tcp_id)
        if (text is None) == (hex_data is None):
            raise ValueError("provide exactly one of text or hex_data")
        data = text.encode("utf-8") if text is not None else bytes.fromhex(hex_data or "")
        if not data or len(data) > 16 * 1024:
            raise ValueError("payload must be from 1 to 16384 bytes")
        item[1].sendall(data)
        item[4][0] = time.monotonic()
        return {"success": True, "status": "sent", "bytes_sent": len(data)}

    def receive(self, challenge_session: str, tcp_id: str, timeout: float = 1.0,
                max_bytes: int = 8192) -> dict[str, Any]:
        item = self._get(challenge_session, tcp_id)
        if type(timeout) not in {int, float} or not 0 <= timeout <= 15:
            raise ValueError("timeout must be from 0 to 15 seconds")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 65536:
            raise ValueError("max_bytes must be from 1 to 65536")
        sock = item[1]
        sock.settimeout(min(.2, max(.01, timeout)))
        end = time.monotonic() + timeout
        while time.monotonic() < end and len(item[3]) < min(max_bytes, MAX_TCP_BUFFER):
            try:
                chunk = sock.recv(min(4096, max_bytes - len(item[3])))
                if not chunk:
                    break
                item[3].extend(chunk)
            except socket.timeout:
                continue
            except OSError as error:
                return {"success": False, "status": "disconnected", "error": type(error).__name__}
        output = bytes(item[3]); item[3].clear()
        item[4][0] = time.monotonic()
        return {"success": True, "status": "received", "data": output.decode("utf-8", "replace"), "hex": output.hex(), "bytes_received": len(output), "truncated": len(output) >= max_bytes}

    def status(self, challenge_session: str, tcp_id: str) -> dict[str, Any]:
        item = self._get(challenge_session, tcp_id)
        return {"success": True, "status": "connected" if item[1].fileno() >= 0 else "closed", "tls": item[2]}

    def close(self, challenge_session: str, tcp_id: str) -> dict[str, Any]:
        item = self._get(challenge_session, tcp_id)
        with self._lock:
            self._items.pop(tcp_id, None)
        try:
            item[1].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        item[1].close()
        return {"success": True, "status": "closed"}

    def close_session(self, challenge_session: str) -> None:
        with self._lock:
            keys = [key for key, item in self._items.items() if item[0] == challenge_session]
        for key in keys:
            try: self.close(challenge_session, key)
            except (KeyError, OSError): pass

    def close_orphans(self, live_sessions: set[str]) -> None:
        with self._lock:
            expired = {item[0] for item in self._items.values()} - live_sessions
        for session_id in expired:
            self.close_session(session_id)

    def session_ids(self) -> set[str]:
        with self._lock:
            return {item[0] for item in self._items.values()}

    def expire_idle(
        self,
        idle_seconds: float = 1800,
        protected_sessions: set[str] | None = None,
    ) -> int:
        now=time.monotonic()
        protected_sessions = protected_sessions or set()
        with self._lock:
            expired=[
                (item[0], key)
                for key, item in self._items.items()
                if item[0] not in protected_sessions
                and now - item[4][0] > idle_seconds
            ]
        for owner,key in expired:
            try:self.close(owner,key)
            except (KeyError,OSError):pass
        return len(expired)

    def close_all(self) -> None:
        with self._lock:
            sessions=[(item[0],key) for key,item in self._items.items()]
        for owner,key in sessions:
            try:self.close(owner,key)
            except (KeyError,OSError):pass

    def _get(self, challenge_session: str, tcp_id: str):
        with self._lock:
            item = self._items.get(tcp_id)
        if not item or item[0] != challenge_session:
            raise KeyError("TCP session not found")
        if time.monotonic()-item[4][0]>1800:
            try:self.close(challenge_session,tcp_id)
            except OSError:pass
            raise KeyError("TCP session expired after 30 minutes idle")
        item[4][0]=time.monotonic()
        return item


def bounded_http_request(scope: TargetScope, method: str, url: str, *, headers: object = None,
                         json_body: object = None, form: object = None, body: str | None = None,
                         timeout: float = 10.0, max_bytes: int = MAX_HTTP_RESPONSE,
                         allow_delete: bool = False, include_sensitive: bool = False,
                         include_full_body: bool = False,
                         cancellation_event: threading.Event | None = None) -> dict[str, Any]:
    from urllib.request import getproxies
    if any(key in getproxies() for key in ("http", "https", "all")):
        raise ScopeError("a system or environment proxy is configured; direct HTTP is blocked to avoid bypassing it")
    method = method.upper() if isinstance(method, str) else ""
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError("method must be GET, HEAD, POST, PUT, PATCH, or DELETE")
    if method == "DELETE" and (not allow_delete or not scope.active_testing):
        raise ScopeError("DELETE requires explicit active_testing authorization")
    if type(timeout) not in {int, float} or not .2 <= timeout <= 20:
        raise ValueError("timeout must be from 0.2 to 20 seconds")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_HTTP_RESPONSE:
        raise ValueError("max_bytes must be from 1 to 1048576")
    if type(include_sensitive) is not bool:
        raise ValueError("include_sensitive must be a boolean")
    if type(include_full_body) is not bool:
        raise ValueError("include_full_body must be a boolean")
    scope.validate_url(url, "http")
    if headers is not None and (not isinstance(headers, dict) or len(headers) > 40):
        raise ValueError("headers must be an object with at most 40 entries")
    safe_headers = {}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", key) or key.lower() in {"host", "connection", "proxy-authorization", "content-length", "transfer-encoding"}:
            raise ValueError("header name is invalid or restricted")
        if not isinstance(value, str) or len(value) > 4096 or "\r" in value or "\n" in value:
            raise ValueError("header value is invalid")
        safe_headers[key] = value
    bodies = sum(value is not None for value in (json_body, form, body))
    if bodies > 1:
        raise ValueError("provide at most one request body type")
    if body is not None and (not isinstance(body, str) or len(body.encode("utf-8")) > MAX_HTTP_BODY):
        raise ValueError("request body exceeds 256 KiB")
    if json_body is not None and len(json.dumps(json_body).encode("utf-8")) > MAX_HTTP_BODY:
        raise ValueError("JSON request body exceeds 256 KiB")
    if form is not None and (not isinstance(form, dict) or len(form) > 128):
        raise ValueError("form must be an object with at most 128 fields")

    current = url
    redirects = []
    request_body = None
    if json_body is not None:
        request_body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        if not any(k.lower()=="content-type" for k in safe_headers): safe_headers["Content-Type"]="application/json"
    elif form is not None:
        from urllib.parse import urlencode
        if not isinstance(form, dict) or len(form) > 128:
            raise ValueError("form must be an object with at most 128 fields")
        request_body = urlencode(form, doseq=True).encode("utf-8")
        if len(request_body) > MAX_HTTP_BODY:
            raise ValueError("form request body exceeds 256 KiB")
        if not any(k.lower()=="content-type" for k in safe_headers): safe_headers["Content-Type"]="application/x-www-form-urlencoded"
    elif body is not None:
        request_body = body.encode("utf-8")
    if request_body is not None:
        safe_headers.setdefault("Content-Length", str(len(request_body)))
    if not any(k.lower()=="accept-encoding" for k in safe_headers): safe_headers["Accept-Encoding"]="identity"
    if not any(k.lower()=="connection" for k in safe_headers): safe_headers["Connection"]="close"
    response_headers: dict[str, str] = {}
    status = 0; raw = b""; truncated = False
    for hop in range(6):
        if cancellation_event and cancellation_event.is_set():
            raise InterruptedError("HTTP operation cancelled")
        scheme, port, host, addresses = scope.validate_url_pinned(current, "http")
        parsed = urlsplit(current)
        if any(c in current for c in "\r\n"):
            raise ValueError("URL may not contain line breaks")
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        host_header = f"[{host}]" if ":" in host else host
        if not default_port: host_header += f":{port}"
        request_headers = {**safe_headers, "Host": host_header}
        path = parsed.path or "/"
        from urllib.parse import quote
        target = quote(path, safe="/%:@!$&'()*+,;=-._~")
        if parsed.query: target += "?" + quote(parsed.query, safe="/?=&%:@!$'()*+,;~-._")
        sock = socket.create_connection((addresses[0], port), timeout=float(timeout))
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.settimeout(float(timeout))
        try:
            headers_text = "".join(f"{key}: {value}\r\n" for key, value in request_headers.items())
            sock.sendall(f"{method} {target} HTTP/1.1\r\n{headers_text}\r\n".encode("iso-8859-1") + (request_body or b""))
            import http.client
            response = http.client.HTTPResponse(sock)
            response.begin()
            status = response.status
            headers_raw = response.getheaders()
            location = response.getheader("Location")
            response_headers = {k: ("[REDACTED]" if k.lower() in _SECRET_HEADERS else (_redact_url(v) if k.lower() == "location" and not include_sensitive else v[:2048]))
                                for k, v in headers_raw if k.lower() != "set-cookie"}
            chunks = bytearray()
            while len(chunks) <= max_bytes:
                if cancellation_event and cancellation_event.is_set():
                    raise InterruptedError("HTTP operation cancelled")
                chunk = response.read(min(8192, max_bytes + 1 - len(chunks)))
                if not chunk: break
                chunks.extend(chunk)
            raw = bytes(chunks)
            truncated = len(raw) > max_bytes or int(response.getheader("Content-Length", "0") or 0) > max_bytes
            raw = raw[:max_bytes]
        finally:
            sock.close()
        if status in {301, 302, 303, 307, 308} and location:
            if hop == 5: raise ScopeError("redirect limit exceeded")
            next_url = urljoin(current, location)
            scope.validate_url(next_url, "http")
            next_parts = urlsplit(next_url)
            next_origin = (next_parts.scheme.lower(), (next_parts.hostname or "").lower().rstrip("."), next_parts.port or (443 if next_parts.scheme.lower()=="https" else 80))
            old_origin = (parsed.scheme.lower(), (parsed.hostname or "").lower().rstrip("."), port)
            if next_origin != old_origin:
                for sensitive_header in list(safe_headers):
                    if sensitive_header.lower() in {"authorization", "cookie"}:
                        safe_headers.pop(sensitive_header, None)
            redirects.append({"status": status, "from": current if include_sensitive else _redact_url(current),
                              "to": next_url if include_sensitive else _redact_url(next_url)})
            if status == 303 or (status in {301, 302} and method == "POST"):
                method, request_body = "GET", None
                for header in ("Content-Length", "Content-Type"):
                    safe_headers.pop(header, None)
            current = next_url
            continue
        content_type = next((value for key,value in response_headers.items() if key.lower()=="content-type"), "")
        decoded = raw.decode("utf-8", "replace") if "text" in content_type.lower() or "json" in content_type.lower() or "javascript" in content_type.lower() or "xml" in content_type.lower() else None
        preview = decoded[:4000] if decoded is not None else None
        if preview is not None and not include_sensitive: preview = _redact_text(preview)
        return {"success": True, "status": "completed", "method": method, "url": current if include_sensitive else _redact_url(current),
                "status_code": status, "headers": response_headers, "body_preview": preview,
                "body_text": decoded if include_full_body and include_sensitive else None,
                "body_bytes": len(raw), "truncated": truncated, "redirects": redirects,
                "evidence": {"response_body_included": decoded is not None, "sensitive_headers_redacted": True,
                             "dns_pinned_to_validated_address": True}}
    raise ScopeError("redirect limit exceeded")


class BrowserManager:
    """Playwright single-worker browser manager with isolated, scope-checked contexts."""
    def __init__(self, edge_path: str | None = None, chrome_path: str | None = None):
        from concurrent.futures import ThreadPoolExecutor
        import shutil
        self.edge_path = edge_path or shutil.which("msedge") or r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        self.chrome_path = chrome_path or shutil.which("chrome") or r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ctf-browser")
        self._pw = None
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def capability(self) -> dict[str, Any]:
        import importlib.util
        return {"playwright_python": importlib.util.find_spec("playwright") is not None,
                "edge_executable": Path(self.edge_path).is_file(),
                "chrome_executable": Path(self.chrome_path).is_file(),
                "browsers": [name for name,path in (("edge",self.edge_path),("chrome",self.chrome_path)) if Path(path).is_file()],
                "visible_by_default": True}

    def call(self, operation: str, session_id: str, browser_id: str | None = None, **params):
        cancel_event = params.pop("cancellation_event", None)
        if cancel_event is not None and not isinstance(cancel_event, threading.Event):
            raise ValueError("invalid internal browser cancellation token")
        future = self._executor.submit(self._call, operation, session_id, browser_id, params)
        deadline = time.monotonic() + 45
        cancellation_sent = False
        try:
            while True:
                try:
                    result = future.result(timeout=.1)
                    if cancellation_sent:
                        raise InterruptedError("browser operation cancelled")
                    return result
                except FutureTimeout:
                    if future.done():
                        raise
                    if cancel_event is not None and cancel_event.is_set() and not cancellation_sent:
                        cancellation_sent = True
                        self.cancel_session(session_id)
                    if time.monotonic() >= deadline:
                        raise TimeoutError("browser operation exceeded its 45 second supervisor timeout")
        except InterruptedError:
            # Wait for Playwright's bounded operation to unwind after route
            # cancellation, then serialize context cleanup on its owner thread.
            try: future.result(timeout=20)
            except Exception: pass
            try: self._executor.submit(self._close_local, session_id).result(timeout=15)
            except Exception: pass
            raise
        except Exception as error:
            if cancellation_sent:
                try: future.result(timeout=20)
                except Exception: pass
                try: self._executor.submit(self._close_local, session_id).result(timeout=15)
                except Exception: pass
                raise InterruptedError("browser operation cancelled") from error
            if operation != "start":
                self._executor.submit(self._close_local, session_id).result(timeout=15)
            raise

    def _call(self, operation: str, session_id: str, browser_id: str | None, params: dict[str, Any]):
        if operation == "start":
            if session_id in self._sessions:
                raise ValueError("a browser is already active for this challenge session")
            if len(self._sessions) >= 4:
                return {"success": False, "status": "resource_limit_exceeded", "error": "at most four browser sessions may be active"}
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as error:
                return {"success": False, "status": "unsupported", "error": "Playwright is not installed in this environment"}
            browser_name=params.get("browser_name", "edge")
            if browser_name not in {"edge", "chrome"}: raise ValueError("browser_name must be edge or chrome")
            executable=self.edge_path if browser_name=="edge" else self.chrome_path
            if not Path(executable).is_file():
                return {"success": False, "status": "unsupported", "error": f"{browser_name} executable was not found"}
            if self._pw is None: self._pw = sync_playwright().start()
            headless = params.get("headless", False)
            if type(headless) is not bool: raise ValueError("headless must be boolean")
            scope = TargetScope.coerce(params["scope"])
            resolver_rules=[]
            for host in scope.hosts:
                try: ipaddress.ip_address(host); continue
                except ValueError: pass
                resolved=_validate_resolved_host(host, scope.allow_local_targets)
                resolver_rules.append(f"MAP {host} {resolved[0]}")
            if resolver_rules: resolver_rules.append("EXCLUDE localhost")
            launch_args=["--host-resolver-rules=" + ",".join(resolver_rules)] if resolver_rules else []
            launch_timeout = params.get("_operation_timeout_ms", 15000)
            if type(launch_timeout) is not int or not 50 <= launch_timeout <= 15000:
                raise ValueError("_operation_timeout_ms must be from 50 to 15000")
            browser = self._pw.chromium.launch(headless=headless, executable_path=executable,
                args=launch_args, timeout=launch_timeout)
            context = browser.new_context(accept_downloads=True)
            page = context.new_page()
            state = {"browser_id": str(uuid.uuid4()), "browser": browser, "context": context,
                     "page": page, "scope": scope, "workspace": str(params["workspace"]),
                     "network": [], "console": [], "downloads": [], "websockets": [], "session_id": session_id,
                     "pending_downloads": [], "request_correlations": {}, "cancel_event": threading.Event(),
                     "response_body_bytes": 0, "response_body_count": 0,
                     "network_request_count": 0, "max_network_requests": int(params.get("max_network_requests", 200)),
                     "evidence_origin": None,
                     "storage_quota_bytes": int(params.get("storage_quota_bytes", 512*1024*1024))}
            if not 1 <= state["max_network_requests"] <= 1000:
                context.close(); browser.close()
                raise ValueError("max_network_requests must be from 1 to 1000")
            page.route("**/*", lambda route: self._route(state, route))
            if not hasattr(page, "route_web_socket"):
                context.close(); browser.close()
                return {"success": False, "status": "unsupported", "error": "This Playwright version cannot enforce target scope for WebSocket connections"}
            page.route_web_socket("**/*", lambda route: self._route_websocket(state, route))
            context.on("page", lambda popup: popup.close() if popup != page else None)
            page.on("request", lambda request: self._record_request(state, request))
            page.on("response", lambda response: self._record_response(state, response))
            page.on("console", lambda message: state["console"].append({"type": message.type, "text": message.text[:2000]}))
            page.on("pageerror", lambda error: state["console"].append({"type": "pageerror", "text": str(error)[:2000]}))
            page.on("download", lambda download: state["pending_downloads"].append(download))
            self._sessions[session_id] = state
            return {"success": True, "status": "started", "browser_session_id": state["browser_id"], "browser": browser_name, "headless": headless}
        state = self._get(session_id, browser_id)
        page = state["page"]
        operation_timeout = params.get("_operation_timeout_ms", 5000)
        if type(operation_timeout) is not int or not 50 <= operation_timeout <= 15000:
            raise ValueError("_operation_timeout_ms must be from 50 to 15000")
        page.set_default_timeout(operation_timeout)
        page.set_default_navigation_timeout(operation_timeout)
        if operation == "navigate":
            state["scope"].validate_url(params["url"], "browser")
            if state["evidence_origin"] is None:
                parsed_target = urlsplit(params["url"])
                state["evidence_origin"] = (parsed_target.scheme.lower(), (parsed_target.hostname or "").lower(),
                    parsed_target.port or (443 if parsed_target.scheme.lower() == "https" else 80))
            response = page.goto(params["url"], wait_until="domcontentloaded", timeout=operation_timeout)
            return {"success": True, "status": "navigated", "url": _redact_url(page.url), "status_code": response.status if response else None}
        if operation == "snapshot":
            text = page.locator("body").inner_text(timeout=5000) if page.locator("body").count() else ""
            body = page.locator("body")
            dom = body.evaluate("el => el.innerHTML") if body.count() else ""
            try: accessibility = body.aria_snapshot() if body.count() else ""
            except (AttributeError, Exception): accessibility = ""
            sensitive = params.get("include_sensitive", False)
            if type(sensitive) is not bool: raise ValueError("include_sensitive must be boolean")
            if not sensitive:
                text, dom, accessibility = _redact_text(text), _redact_text(dom), _redact_text(accessibility)
            return {"success": True, "status": "completed", "url": _redact_url(page.url) if not sensitive else page.url,
                    "title": page.title(), "text": text[:MAX_PAGE_TEXT], "dom_html": dom[:MAX_PAGE_TEXT],
                    "accessibility_tree": accessibility[:MAX_PAGE_TEXT],
                    "truncated": any(len(value)>MAX_PAGE_TEXT for value in (text,dom,accessibility)),
                    "sensitive_data_redacted": not sensitive}
        if operation == "screenshot":
            filename = f"Reports/browser-{uuid.uuid4()}.png"
            target = Path(state["workspace"]) / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(target), full_page=bool(params.get("full_page", False)), timeout=15000)
            if target.stat().st_size > 8 * 1024 * 1024:
                target.unlink(missing_ok=True)
                return {"success": False, "status": "quota_exceeded", "error": "screenshot exceeds the 8 MiB artifact limit"}
            if _workspace_size(Path(state["workspace"])) > state["storage_quota_bytes"]:
                target.unlink(missing_ok=True)
                return {"success": False, "status": "quota_exceeded", "error": "session storage quota would be exceeded"}
            return {"success": True, "status": "completed", "artifact": filename}
        if operation == "click":
            if params.get("selector"):
                page.locator(params["selector"]).click(timeout=5000)
            else:
                page.get_by_text(params["text"], exact=bool(params.get("exact", False))).click(timeout=5000)
            return {"success": True, "status": "completed", "url": _redact_url(page.url)}
        if operation == "fill":
            page.locator(params["selector"]).fill(params["value"], timeout=5000)
            return {"success": True, "status": "completed"}
        if operation == "press":
            page.locator(params["selector"]).press(params["key"], timeout=5000)
            return {"success": True, "status": "completed", "url": _redact_url(page.url)}
        if operation == "select":
            value = params["value"]
            if not isinstance(value, str): raise ValueError("select value must be a string")
            page.locator(params["selector"]).select_option(value, timeout=5000)
            return {"success": True, "status": "completed"}
        if operation == "wait":
            milliseconds = params.get("milliseconds", 1000)
            if type(milliseconds) is not int or not 0 <= milliseconds <= 10000:
                raise ValueError("milliseconds must be from 0 to 10000")
            page.wait_for_timeout(milliseconds)
            return {"success": True, "status": "completed", "url": page.url}
        if operation == "wait_for":
            selector=params.get("selector", "")
            state_name=params.get("state", "visible")
            timeout=params.get("timeout_ms", 5000)
            if not isinstance(selector,str) or not selector or state_name not in {"attached","detached","visible","hidden"} or type(timeout) is not int or not 1<=timeout<=15000:
                raise ValueError("selector, a supported state, and timeout_ms from 1 to 15000 are required")
            page.locator(selector).wait_for(state=state_name,timeout=timeout)
            return {"success":True,"status":"completed","state":state_name}
        if operation == "page_info":
            return {"success": True, "status": "completed", "url": _redact_url(page.url), "title": page.title(), "viewport": page.viewport_size}
        if operation == "links":
            links = page.locator("a").evaluate_all("els => els.slice(0,200).map(a => ({text:a.innerText.slice(0,300), href:a.href}))")
            return {"success": True, "status": "completed", "links": [{**link, "href": _redact_url(link["href"])} for link in links]}
        if operation == "forms":
            forms = page.locator("form").evaluate_all("els => els.slice(0,100).map(f => ({action:f.action,method:f.method,fields:Array.from(f.elements).slice(0,100).map(x=>({name:x.name,type:x.type,required:x.required}))}))")
            return {"success": True, "status": "completed", "forms": [{**form, "action": _redact_url(form["action"])} for form in forms]}
        if operation == "cookies":
            return {"success": True, "status": "completed", "cookies": state["context"].cookies()}
        if operation == "storage":
            value = page.evaluate("() => ({localStorage:Object.fromEntries(Object.keys(localStorage).slice(0,100).map(k=>[k,localStorage.getItem(k)])),sessionStorage:Object.fromEntries(Object.keys(sessionStorage).slice(0,100).map(k=>[k,sessionStorage.getItem(k)]))})")
            return {"success": True, "status": "completed", "storage": value}
        if operation == "network":
            return {"success": True, "status": "completed", "entries": state["network"][-100:], "websocket_messages": state["websockets"][-100:]}
        if operation == "console":
            return {"success": True, "status": "completed", "entries": state["console"][-100:]}
        if operation == "download":
            if not state["pending_downloads"]:
                try:
                    state["pending_downloads"].append(page.wait_for_event("download", timeout=1500))
                except Exception:
                    pass
            pending, state["pending_downloads"] = state["pending_downloads"], []
            for download in pending:
                self._save_download(state, download)
            return {"success": True, "status": "completed", "downloads": state["downloads"][-20:]}
        if operation == "close":
            state["context"].close(); state["browser"].close(); self._sessions.pop(session_id, None)
            return {"success": True, "status": "closed"}
        raise ValueError("unsupported browser operation")

    def session_ids(self) -> set[str]:
        return set(self._executor.submit(lambda: tuple(self._sessions)).result(timeout=10))

    def close_orphans(self, live_sessions: set[str]) -> None:
        failures = []
        for session_id in self.session_ids() - live_sessions:
            if not self.close_session(session_id):
                failures.append(session_id)
        if failures:
            raise RuntimeError("could not close orphan browser sessions")

    def close_all(self):
        failures = []
        for session_id in self.session_ids():
            if not self.close_session(session_id):
                failures.append(session_id)
        try:
            if self._pw:
                self._executor.submit(self._pw.stop).result(timeout=10)
        finally:
            self._pw = None
            self._executor.shutdown(wait=True, cancel_futures=True)
        if failures:
            raise RuntimeError("could not close all browser sessions")

    def close_session(self, session_id: str) -> bool:
        try:
            if session_id not in self.session_ids():
                return True
            self.call("close", session_id)
            return session_id not in self.session_ids()
        except Exception:
            return False

    def cancel_session(self, session_id: str) -> None:
        """Signal an in-flight browser action; routed requests will be aborted."""
        state = self._sessions.get(session_id)
        if state:
            state["cancel_event"].set()

    def _close_local(self, session_id: str) -> None:
        state=self._sessions.pop(session_id,None)
        if state:
            try: state["context"].close()
            finally: state["browser"].close()

    def _get(self, session_id, browser_id):
        state = self._sessions.get(session_id)
        if not state or (browser_id and browser_id != state["browser_id"]):
            raise KeyError("browser session not found")
        return state

    @staticmethod
    def _route(state, route):
        try:
            if state["cancel_event"].is_set():
                route.abort("aborted"); return
            state["network_request_count"] += 1
            if state["network_request_count"] > state["max_network_requests"]:
                state["network"].append({"kind": "request", "url": _redact_url(route.request.url)[:2048],
                    "method": route.request.method, "status": "blocked_request_budget"})
                del state["network"][:-200]
                route.abort("blockedbyclient"); return
            state["scope"].validate_url(route.request.url, "browser")
            if route.request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} and not state["scope"].active_testing:
                raise ScopeError("state-changing browser requests require explicit active_testing authorization")
            route.continue_()
        except (ScopeError, ValueError):
            route.abort("blockedbyclient")

    @staticmethod
    def _route_websocket(state, route):
        try:
            state["scope"].validate_websocket_url(route.url)
            server = route.connect_to_server()
            def record(direction, message):
                raw = message if isinstance(message, bytes) else str(message).encode("utf-8", "replace")
                state["websockets"].append({"direction": direction, "bytes": len(raw),
                    "sha256": __import__("hashlib").sha256(raw[:1024*1024]).hexdigest(), "truncated_hash_input": len(raw)>1024*1024})
                del state["websockets"][:-100]
            route.on_message(lambda message: (record("outbound", message), server.send(message)))
            server.on_message(lambda message: (record("inbound", message), route.send(message)))
            state["network"].append({"kind": "websocket", "url": _redact_url(route.url)[:2048]})
        except (ScopeError, ValueError):
            route.close(code=1008, reason="target is outside this session's authorized scope")

    @staticmethod
    def _record_request(state, request):
        request_id=str(uuid.uuid4())
        state["request_correlations"][id(request)]={"request_id":request_id,"started":time.monotonic()}
        if len(state["request_correlations"])>400:
            state["request_correlations"].pop(next(iter(state["request_correlations"])),None)
        redirected_from=request.redirected_from
        state["network"].append({"kind": "request", "request_id": request_id, "redirected_from": _redact_url(redirected_from.url) if redirected_from else None,
            "method": request.method, "url": _redact_url(request.url)[:2048], "resource_type": request.resource_type,
            "headers": _redact_headers(request.headers), "post_data_present": bool(request.post_data)})
        del state["network"][:-200]

    @staticmethod
    def _record_response(state, response):
        request=response.request
        correlated=state["request_correlations"].pop(id(request),None)
        body_evidence = BrowserManager._capture_response_body(state, response)
        state["network"].append({"kind": "response", "request_id": correlated["request_id"] if correlated else None,
            "duration_ms": round((time.monotonic()-correlated["started"])*1000,2) if correlated else None,
            "url": _redact_url(response.url)[:2048], "status": response.status, "headers": _redact_headers(response.headers),
            "body_evidence": body_evidence})
        del state["network"][:-200]

    @staticmethod
    def _capture_response_body(state, response):
        """Persist only bounded, same-origin textual responses as private artifacts."""
        try:
            content_type = str(response.headers.get("content-type", "")).split(";", 1)[0].lower()
            parsed = urlsplit(response.url)
            response_origin = (parsed.scheme.lower(), (parsed.hostname or "").lower(),
                parsed.port or (443 if parsed.scheme.lower() == "https" else 80))
            if state.get("evidence_origin") and response_origin != state["evidence_origin"]:
                return {"status": "skipped_cross_origin", "content_type": content_type[:120]}
            if content_type not in {"application/json", "text/json", "application/javascript",
                                    "text/javascript", "text/html", "text/plain", "application/xml", "text/xml"}:
                return {"status": "unsupported_content_type", "content_type": content_type[:120]}
            length = response.headers.get("content-length")
            if length is None or not str(length).isdigit():
                return {"status": "skipped_unknown_size", "content_type": content_type}
            declared = int(length)
            if declared > 128 * 1024:
                return {"status": "skipped_body_limit", "declared_bytes": declared, "content_type": content_type}
            if state["response_body_count"] >= 16 or state["response_body_bytes"] + declared > 1024 * 1024:
                return {"status": "skipped_session_capture_budget", "declared_bytes": declared, "content_type": content_type}
            body = response.body()
            if len(body) > 128 * 1024 or state["response_body_bytes"] + len(body) > 1024 * 1024:
                return {"status": "skipped_body_limit", "declared_bytes": declared, "actual_bytes": len(body), "content_type": content_type}
            root = Path(state["workspace"])
            if _workspace_size(root) + len(body) > state["storage_quota_bytes"]:
                return {"status": "quota_exceeded", "content_type": content_type}
            name = f"Reports/BrowserEvidence-{uuid.uuid4()}.bin"
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if len(body) > 128 * 1024 or _workspace_size(root) + len(body) > state["storage_quota_bytes"]:
                return {"status": "quota_exceeded", "content_type": content_type}
            target.write_bytes(body)
            state["response_body_bytes"] += len(body)
            state["response_body_count"] += 1
            return {"status": "captured", "content_type": content_type, "body_bytes": len(body),
                "sha256": __import__("hashlib").sha256(body).hexdigest(), "artifact": name,
                "provenance": "same_origin_browser_response", "artifact_is_session_private": True}
        except Exception as error:
            return {"status": "unavailable", "reason": type(error).__name__}

    @staticmethod
    def _save_download(state, download):
        from pathlib import Path
        name = Path(download.suggested_filename).name[:100] or "download.bin"
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
        target = Path(state["workspace"]) / "Challenges" / "browser_downloads" / f"{uuid.uuid4()}_{name}"
        target.parent.mkdir(parents=True, exist_ok=True)
        download.save_as(str(target))
        size = target.stat().st_size
        if size > 32*1024*1024 or _workspace_size(Path(state["workspace"])) > state["storage_quota_bytes"]:
            target.unlink(missing_ok=True)
            state["downloads"].append({"status": "rejected", "reason": "download exceeds the individual or session quota", "suggested_filename": name, "size": size})
            return
        state["downloads"].append({"status": "saved", "artifact": target.relative_to(Path(state["workspace"])).as_posix(), "suggested_filename": name, "size": size})
        del state["downloads"][:-20]


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {key: ("[REDACTED]" if key.lower() in _SECRET_HEADERS else str(value)[:2048]) for key, value in list(headers.items())[:100]}


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    from urllib.parse import parse_qsl, urlencode, urlunsplit
    query = [(key, "[REDACTED]" if re.search(r"(?i)(token|secret|password|passwd|api[_-]?key|session|auth)", key) else value)
             for key, value in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _redact_text(value: str) -> str:
    return re.sub(r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key|authorization)\b\s*[:=]\s*[\"']?)[^\s\"'&,;<>]{1,512}", r"\1[REDACTED]", value)


def _workspace_size(root: Path) -> int:
    total=0
    for directory, dirs, files in __import__("os").walk(root, followlinks=False):
        base=Path(directory)
        for name in dirs+files:
            item=base/name
            if item.is_symlink() or getattr(item.lstat(),"st_file_attributes",0)&0x400:
                raise ValueError("session workspace contains a reparse point")
        for name in files:
            total+=(base/name).stat().st_size
    return total
