import asyncio, ipaddress, socket, time
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException, Request


def _public(host: str, port: int) -> bool:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)


async def safe_url(url: str) -> bool:
    """HTTPS only, and every resolved address must be public (SSRF guard)."""
    try:
        p = urlsplit(url)
        port = p.port or 443
    except ValueError:
        return False
    if p.scheme != "https" or not p.hostname:
        return False
    return await asyncio.to_thread(_public, p.hostname, port)


async def guard(request: httpx.Request) -> None:
    """httpx request hook: runs for the first request AND every redirect hop."""
    if not await safe_url(str(request.url)):
        raise httpx.RequestError("Blocked non-public or non-HTTPS URL")


class RateLimit:
    def __init__(self, n: int, window: float):
        self.n, self.w, self.hits = n, window, {}

    def __call__(self, request: Request):
        user = getattr(request.state, "user_id", None) or (request.client.host if request.client else "unknown")
        ip = request.client.host if request.client else "unknown"
        key = f"{user}:{ip}"
        now = time.monotonic()
        q = [t for t in self.hits.get(key, []) if now - t < self.w]
        if len(q) >= self.n:
            raise HTTPException(429, "Rate limit reached. Wait a minute and retry.")
        q.append(now)
        self.hits[key] = q
        request.state.rate_limit_remaining = max(0, self.n - len(q))
        request.state.rate_limit_limit = self.n


def finding(type_, value, source, url, provider, status="Observed", conf="High", why="", method="passive"):
    """Same shape the frontend's F() produces; the UI adds id/inv/timestamp."""
    return {"type": type_, "value": str(value)[:500], "source": source, "url": url,
            "provider": provider, "status": status, "conf": conf, "why": why, "method": method}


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
    import json, os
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
    If neither is set, API is open (dev only) and server storage remains disabled."""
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
