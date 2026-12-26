import asyncio, datetime, hashlib, ipaddress, os, socket, time
from collections import OrderedDict
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException, Request

PAID_PROVIDER_ENV_KEYS = (
    "BRAVE_API_KEY",
    "GOOGLE_CSE_KEY",
    "BING_API_KEY",
    "YANDEX_API_KEY",
    "VT_API_KEY",
    "SHODAN_API_KEY",
    "CENSYS_API_TOKEN",
    "CENSYS_API_ID",
    "SECURITYTRAILS_API_KEY",
    "URLSCAN_API_KEY",
    "PDCP_API_KEY",
    "DNSDUMPSTER_API_KEY",
)


def _is_public_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip.split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return (
            ip.is_global
            and not ip.is_private
            and not ip.is_loopback
            and not ip.is_link_local
            and not ip.is_multicast
            and not ip.is_reserved
            and not ip.is_unspecified
        )
    except ValueError:
        return False


def resolve_public_ip(host: str, port: int) -> str | None:
    """Resolve host and return first IP only if EVERY resolved address is strictly public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    ips = [i[4][0].split("%")[0] for i in infos]
    if not all(_is_public_ip(ip) for ip in ips):
        return None
    return ips[0]


def _public(host: str, port: int) -> bool:
    return resolve_public_ip(host, port) is not None


async def safe_url(url: str) -> bool:
    """HTTPS only, and every resolved address must be strictly public (SSRF guard)."""
    try:
        p = urlsplit(url)
        port = p.port or 443
    except ValueError:
        return False
    if p.scheme != "https" or not p.hostname:
        return False
    return await asyncio.to_thread(_public, p.hostname, port)


async def guard(request: httpx.Request) -> None:
    """httpx request hook: runs for the first request AND every redirect hop, pinning resolved IP."""
    p = urlsplit(str(request.url))
    port = p.port or 443
    if p.scheme != "https" or not p.hostname:
        raise httpx.RequestError("Blocked non-public or non-HTTPS URL")
    pinned = await asyncio.to_thread(resolve_public_ip, p.hostname, port)
    if not pinned:
        raise httpx.RequestError("Blocked non-public or non-HTTPS URL")
    request.extensions["pinned_ip"] = pinned


def validate_runtime_config() -> None:
    """Fail closed in production/Render or when paid provider keys are configured without auth."""
    env_mode = os.environ.get("ENV", "development").strip().lower()
    is_prod = env_mode == "production" or bool(os.environ.get("RENDER"))
    has_auth = bool(os.environ.get("OBSYDRA_API_TOKEN") or os.environ.get("OBSYDRA_USERS"))
    if is_prod and not has_auth:
        raise RuntimeError(
            "Authentication is required in production: set OBSYDRA_API_TOKEN or OBSYDRA_USERS."
        )
    has_paid = any(bool(os.environ.get(k, "").strip()) for k in PAID_PROVIDER_ENV_KEYS)
    if has_paid and not has_auth:
        raise RuntimeError(
            "Paid provider keys are configured without authentication: set OBSYDRA_API_TOKEN or OBSYDRA_USERS."
        )


def _client_ip(request: Request) -> str:
    trust_proxy = os.environ.get("TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    if trust_proxy:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()[:64]
    return request.client.host if request.client else "unknown"


class RateLimit:
    def __init__(self, n: int, window: float, max_keys: int = 10000):
        self.n, self.w, self.max_keys = n, window, max_keys
        self.hits: OrderedDict[str, list[float]] = OrderedDict()

    def __call__(self, request: Request):
        ip = _client_ip(request)
        user = getattr(request.state, "user_id", None) or ip
        key = f"{user}:{ip}"
        now = time.monotonic()
        q = [t for t in self.hits.get(key, []) if now - t < self.w]
        if len(q) >= self.n:
            raise HTTPException(429, "Rate limit reached. Wait a minute and retry.")
        q.append(now)
        self.hits[key] = q
        self.hits.move_to_end(key)
        while len(self.hits) > self.max_keys:
            self.hits.popitem(last=False)
        request.state.rate_limit_remaining = max(0, self.n - len(q))
        request.state.rate_limit_limit = self.n


def finding(type_, value, source, url, provider, status="Observed", conf="High", why="", method="passive", query=""):
    """Same shape the frontend's F() produces, with UTC provenance and raw hash."""
    val_str = str(value)[:500]
    collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw_hash = hashlib.sha256(f"{provider}|{source}|{url}|{val_str}".encode("utf-8", "ignore")).hexdigest()[:16]
    return {
        "type": type_,
        "value": val_str,
        "source": source,
        "url": url,
        "provider": provider,
        "status": status,
        "conf": conf,
        "why": why,
        "method": method,
        "collected_at": collected_at,
        "raw_hash": raw_hash,
        "query": query,
    }


async def prov(pid, fn, skip=(), pre=None):
    """Run one provider; always return (id, status-dict, findings) so failures are explicit, never silent."""
    if pid in skip:
        return pid, {"status": "skipped"}, []
    if pre:
        return pid, {"status": pre}, []
    try:
        fs = await fn()
    except httpx.HTTPStatusError as e:  # never echo URLs: they may carry API keys
        return pid, {"status": "failed", "detail": f"HTTP {e.response.status_code}"}, []
    except httpx.TimeoutException:
        return pid, {"status": "failed", "detail": "timeout"}, []
    except (httpx.HTTPError, KeyError, ValueError, TypeError):
        return pid, {"status": "failed", "detail": "request error"}, []
    return pid, {"status": "ok" if fs else "empty", "count": len(fs)}, fs


def _parse_users():
    """Parse OBSYDRA_USERS (JSON object {token: user_id} or comma-separated token:user_id) plus OBSYDRA_API_TOKEN."""
    import json
    users = {}
    raw = os.environ.get("OBSYDRA_USERS", "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                for tok, uid in parsed.items():
                    if tok and uid:
                        users[str(tok)] = str(uid)[:64]
        except ValueError:
            for item in raw.split(","):
                if ":" in item:
                    tok, uid = item.split(":", 1)
                    if tok.strip() and uid.strip():
                        users[tok.strip()] = uid.strip()[:64]
    tok = os.environ.get("OBSYDRA_API_TOKEN", "").strip()
    if tok:
        users.setdefault(tok, "default")
    return users


def auth(request: Request):
    """Bearer auth supporting single OBSYDRA_API_TOKEN or multi-user OBSYDRA_USERS.
    If neither is set, API is open (loopback dev only) and server storage remains disabled."""
    import hmac
    users = _parse_users()
    request.state.user_id = "default"
    if not users or request.url.path == "/health" or request.method == "OPTIONS":
        return
    got = request.headers.get("authorization", "")
    if not got.startswith("Bearer "):
        raise HTTPException(401, "Missing or invalid API token")
    token = got[7:]
    for valid_tok, uid in users.items():
        if hmac.compare_digest(token.encode(), valid_tok.encode()):
            request.state.user_id = uid
            return
    raise HTTPException(401, "Missing or invalid API token")


def get_user_id(request: Request) -> str:
    return getattr(request.state, "user_id", "default")
