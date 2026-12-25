"""Security primitives: SSRF guard, target URL validation, API key auth, and rate limiting."""

from __future__ import annotations

import hmac
import ipaddress
import socket
import time
from collections import defaultdict
from typing import Optional
from urllib.parse import urlparse, urlunparse

from fastapi import Header, HTTPException, Request, status

from .config import get_settings

# Cloud instance metadata and link-local ranges that should never be scanned
_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}


class TargetValidationError(ValueError):
    """Raised when a target URL is malformed or blocked by SSRF policy."""


def normalize_and_validate_target(
    raw_url: str,
    *,
    allow_private: Optional[bool] = None,
) -> str:
    """Validate an HTTP(S) target URL and enforce SSRF protection."""
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.ALLOW_PRIVATE_TARGETS

    url = (raw_url or "").strip()
    if not url:
        raise TargetValidationError("Target URL is required.")

    if "://" not in url:
        url = f"https://{url}"

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise TargetValidationError("Only http:// and https:// schemes are permitted.")

    if parsed.username or parsed.password:
        raise TargetValidationError("Embedded credentials in target URL are not permitted.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise TargetValidationError("Target URL must include a valid hostname.")

    if hostname in _METADATA_HOSTS and not settings.ALLOW_CLOUD_METADATA:
        raise TargetValidationError(f"Target host '{hostname}' is blocked by SSRF policy.")

    # Validate resolved IP addresses (defensive check against DNS rebinding / metadata SSRF)
    _check_host_ips(hostname, allow_private=allow_private, allow_metadata=settings.ALLOW_CLOUD_METADATA)

    # Reconstruct clean normalized URL without fragment
    netloc = parsed.netloc
    path = parsed.path or "/"
    normalized = urlunparse((parsed.scheme, netloc, path, "", parsed.query, ""))
    return normalized


def _check_host_ips(hostname: str, *, allow_private: bool, allow_metadata: bool) -> None:
    try:
        ip_literal = ipaddress.ip_address(hostname)
        ips = [ip_literal]
    except ValueError:
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            ips = list({ipaddress.ip_address(info[4][0]) for info in infos})
        except socket.gaierror as exc:
            raise TargetValidationError(f"Unable to resolve target host '{hostname}': {exc}") from exc

    for ip in ips:
        if ip.is_link_local and not allow_metadata:
            raise TargetValidationError(f"Link-local/metadata IP '{ip}' is blocked by SSRF policy.")
        if ip.is_multicast or ip.is_unspecified:
            raise TargetValidationError(f"IP address '{ip}' is not a valid scan target.")
        if (ip.is_private or ip.is_loopback or ip.is_reserved) and not allow_private:
            raise TargetValidationError(
                f"Private/loopback IP '{ip}' is blocked. Set ALLOW_PRIVATE_TARGETS=true for authorized local labs."
            )


def verify_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
    """Enforce constant-time API key authentication when API_KEY is configured."""
    expected = get_settings().API_KEY.strip()
    if not expected:
        return  # Auth disabled for local development
    if not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )


class SlidingWindowRateLimiter:
    """Lightweight in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        recent = [t for t in self._hits[key] if t > cutoff]
        if len(recent) >= self.max_requests:
            self._hits[key] = recent
            return False
        recent.append(now)
        self._hits[key] = recent
        return True


_limiter: Optional[SlidingWindowRateLimiter] = None


def enforce_rate_limit(request: Request) -> None:
    global _limiter
    settings = get_settings()
    if _limiter is None:
        _limiter = SlidingWindowRateLimiter(
            settings.RATE_LIMIT_REQUESTS,
            settings.RATE_LIMIT_WINDOW_SECONDS,
        )
    client_ip = request.client.host if request.client else "unknown"
    if not _limiter.check(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please retry shortly.",
            headers={"Retry-After": str(settings.RATE_LIMIT_WINDOW_SECONDS)},
        )
