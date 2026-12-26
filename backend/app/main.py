import asyncio
import ipaddress
import os
import shutil
import tempfile
from pathlib import Path
import re
from typing import Literal
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi import Path as P_
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from .company import run_company
from . import store
from contextlib import asynccontextmanager
from .core import RateLimit, auth, get_user_id, validate_runtime_config
from .domain import DOMAIN_RE, run_domain
from .email_intel import run_email
from .ip_intel import run_ip
from .correlate import correlate
from .gaps import gaps
from .media import MediaError, analyze, compare_dhashes
from .search import SEARCH_PROVIDERS, run_expand, run_search
from .username import PLATFORM_META, PLATFORMS, run_username

@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_runtime_config()
    yield


app = FastAPI(title="OBSYDRA Intelligence API", version="2.0.0", dependencies=[Depends(auth)], lifespan=lifespan)


@app.middleware("http")
async def hardening(request: Request, call_next):
    path, cl = request.url.path, request.headers.get("content-length", "")
    lim = int(os.environ.get("MAX_UPLOAD_MB", "100")) * 2**20 if path == "/api/media" else 6 * 2**20
    if cl.isdigit() and int(cl) > lim:
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Frame-Options": "DENY"})
    if hasattr(request.state, "rate_limit_remaining"):
        resp.headers["X-RateLimit-Remaining"] = str(request.state.rate_limit_remaining)
        resp.headers["X-RateLimit-Limit"] = str(request.state.rate_limit_limit)
    if path.startswith("/api/") and request.method != "OPTIONS":
        try:
            uid = getattr(request.state, "user_id", "default")
            await asyncio.to_thread(store.audit_add, request.client.host if request.client else "unknown", request.method, path, resp.status_code, uid)
        except Exception:  # auditing must never break a request
            pass
    return resp


origins = [o.strip() for o in os.environ.get(
    "ALLOWED_ORIGINS", "https://bhaktabsharma.github.io,http://localhost:5500,http://127.0.0.1:5500,http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
limit = RateLimit(30, 60)


class Custom(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    template: str = Field(max_length=200)

    @field_validator("template")
    @classmethod
    def ok(cls, v):
        if not v.startswith("https://") or "{u}" not in v:
            raise ValueError("template must be https:// and contain {u}")
        return v


class UserReq(BaseModel):
    username: str
    custom: list[Custom] = Field(default_factory=list, max_length=30)
    categories: list[str] | None = None

    @field_validator("username")
    @classmethod
    def valid(cls, v):
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,40}", v):
            raise ValueError("username must be 2-40 chars: letters, digits, . _ -")
        return v


class SearchReq(BaseModel):
    q: str = Field(min_length=2, max_length=300)
    engines: list[str] = ["brave", "google"]
    search_type: Literal["web", "news", "image"] = "web"
    fallback: bool = True

    @field_validator("engines")
    @classmethod
    def eng(cls, v):
        if not v or not set(v) <= {"brave", "google"}:
            raise ValueError("engines must be a subset of: brave, google")
        return v


class MultiSearchReq(BaseModel):
    q: str = Field(min_length=2, max_length=300)
    engines: list[str] = ["brave", "google", "news"]
    search_type: Literal["web", "news", "image"] = "web"
    fallback: bool = True

    @field_validator("engines")
    @classmethod
    def eng(cls, v):
        if not v or not set(v) <= set(SEARCH_PROVIDERS.keys()):
            raise ValueError(f"engines must be a subset of: {', '.join(sorted(SEARCH_PROVIDERS))}")
        return v


@app.get("/health")
def health():
    has_auth = bool(os.environ.get("OBSYDRA_API_TOKEN") or os.environ.get("OBSYDRA_USERS"))
    return {"status": "ok", "service": "obsydra-api", "version": app.version, "auth": has_auth}


@app.get("/api/providers")
def providers():  # booleans only: key values are never returned
    e = os.environ
    return {
        "search": {
            "brave": bool(e.get("BRAVE_API_KEY")),
            "google": bool(e.get("GOOGLE_CSE_KEY") and e.get("GOOGLE_CSE_CX")),
            "bing": bool(e.get("BING_API_KEY")),
            "yandex": bool(e.get("YANDEX_API_KEY") and e.get("YANDEX_FOLDER_ID")),
            "news": True,
        },
        "virustotal": bool(e.get("VT_API_KEY")),
        "shodan": bool(e.get("SHODAN_API_KEY")),
        "censys": bool(e.get("CENSYS_API_TOKEN") or (e.get("CENSYS_API_ID") and e.get("CENSYS_API_SECRET"))),
        "securitytrails": bool(e.get("SECURITYTRAILS_API_KEY")),
        "urlscan": bool(e.get("URLSCAN_API_KEY")),
        "projectdiscovery": bool(e.get("PDCP_API_KEY")),
        "dnsdumpster": bool(e.get("DNSDUMPSTER_API_KEY")),
        "github_token": bool(e.get("GITHUB_TOKEN")),
        "tools": {
            "ffmpeg": bool(shutil.which("ffmpeg")),
            "ffprobe": bool(shutil.which("ffprobe")),
            "tesseract": bool(shutil.which("tesseract")),
        },
        "username_platforms": len(PLATFORMS),
    }


@app.get("/api/username/platforms")
def username_platforms():
    return {
        "count": len(PLATFORM_META),
        "platforms": [{"name": k, "template": v["url"], "category": v["cat"], "has_api": "api" in v} for k, v in PLATFORM_META.items()],
    }


@app.post("/api/username", dependencies=[Depends(limit)])
async def username(req: UserReq):
    return await run_username(req.username, [c.model_dump() for c in req.custom], categories=req.categories)


@app.post("/api/search", dependencies=[Depends(limit)])
async def search(req: SearchReq):
    return await run_search(req.q, req.engines, os.environ, search_type=req.search_type, fallback=req.fallback)


@app.post("/api/search/multi", dependencies=[Depends(limit)])
async def search_multi(req: MultiSearchReq):
    return await run_search(req.q, req.engines, os.environ, search_type=req.search_type, fallback=req.fallback)


class DomainReq(BaseModel):
    domain: str
    fetch_site: bool = False
    skip: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("domain")
    @classmethod
    def dom(cls, v):
        v = v.strip().lower().rstrip(".")
        if not DOMAIN_RE.fullmatch(v):
            raise ValueError("invalid domain name")
        return v


class IpReq(BaseModel):
    ip: str
    skip: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, v):
        v = v.strip()
        ipaddress.ip_address(v)
        return v


class EmailReq(BaseModel):
    email: str
    skip: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("email")
    @classmethod
    def valid_email(cls, v):
        v = v.strip()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", v) or len(v) > 254:
            raise ValueError("invalid email address")
        return v


class CompanyReq(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    skip: list[str] = Field(default_factory=list, max_length=20)


class GapReq(BaseModel):
    type: Literal["domain", "company", "username", "ip", "email", "query"]
    value: str = Field(min_length=1, max_length=300)
    providers: dict[str, str] = Field(default_factory=dict, max_length=30)


@app.post("/api/domain", dependencies=[Depends(limit)])
async def domain(req: DomainReq):
    return await run_domain(req.domain, req.fetch_site, set(req.skip), os.environ)


@app.post("/api/ip", dependencies=[Depends(limit)])
async def ip_lookup(req: IpReq):
    return await run_ip(req.ip, set(req.skip), os.environ)


@app.post("/api/email", dependencies=[Depends(limit)])
async def email_lookup(req: EmailReq):
    return await run_email(req.email, set(req.skip), os.environ)


@app.post("/api/company", dependencies=[Depends(limit)])
async def company(req: CompanyReq):
    return await run_company(req.name, set(req.skip), os.environ)


@app.post("/api/gaps", dependencies=[Depends(limit)])
def gap(req: GapReq):
    return {"gaps": gaps(req.type, req.value, req.providers)}


media_limit, media_sem = RateLimit(6, 60), asyncio.Semaphore(2)


@app.post("/api/media", dependencies=[Depends(media_limit)])
async def media(
    file: UploadFile = File(...),
    ocr: bool = Form(True),
    max_frames: int = Form(12),
    scene_threshold: float = Form(0.3),
    skip: str = Form(""),
):
    max_frames, cap = max(1, min(max_frames, 24)), int(os.environ.get("MAX_UPLOAD_MB", "100")) * 2**20
    async with media_sem:
        with tempfile.TemporaryDirectory() as d:
            p, n = Path(d) / "upload.bin", 0
            with open(p, "wb") as out:
                while chunk := await file.read(1 << 20):
                    n += len(chunk)
                    if n > cap:
                        raise HTTPException(413, f"File exceeds the {cap // 2**20} MB limit")
                    out.write(chunk)
            if n == 0:
                raise HTTPException(400, "Empty file")
            try:
                return await asyncio.to_thread(analyze, p, ocr, max_frames, {x for x in skip.split(",") if x}, Path(d), scene_threshold)
            except MediaError as e:
                raise HTTPException(415, str(e))


class CompareHashReq(BaseModel):
    hash_a: str = Field(pattern=r"^[0-9a-fA-F]{16}$")
    hash_b: str = Field(pattern=r"^[0-9a-fA-F]{16}$")


@app.post("/api/media/compare", dependencies=[Depends(limit)])
def media_compare(req: CompareHashReq):
    return compare_dhashes(req.hash_a, req.hash_b)


class Q(BaseModel):
    category: str = Field(max_length=60)
    query: str = Field(min_length=2, max_length=300)


class ExpandReq(BaseModel):
    queries: list[Q] = Field(min_length=1, max_length=6)
    engines: list[str] = ["brave", "google"]

    @field_validator("engines")
    @classmethod
    def eng(cls, v):
        if not v or not set(v) <= {"brave", "google"}:
            raise ValueError("engines must be a subset of: brave, google")
        return v


class CF(BaseModel):
    id: str = Field(max_length=64)
    type: str = Field(max_length=60)
    value: str = Field(max_length=500)
    url: str = Field("", max_length=1000)
    provider: str = Field(max_length=30)
    source: str = Field("", max_length=100)


class CorrReq(BaseModel):
    findings: list[CF] = Field(max_length=3000)


@app.post("/api/expand", dependencies=[Depends(limit)])
async def expand(req: ExpandReq):
    return await run_expand([q.model_dump() for q in req.queries], req.engines, os.environ)


@app.post("/api/correlate", dependencies=[Depends(limit)])
def corr(req: CorrReq):
    return correlate(req.findings)


def _need_token():
    if not (os.environ.get("OBSYDRA_API_TOKEN") or os.environ.get("OBSYDRA_USERS")):
        raise HTTPException(403, "Server storage is disabled until OBSYDRA_API_TOKEN is set")


class InvBody(BaseModel):
    investigation: dict
    findings: list[dict] = Field(max_length=3000)


@app.put("/api/investigations/{iid}")
def inv_put(request: Request, body: InvBody, iid: str = P_(pattern=r"^[a-z0-9]{3,20}$")):
    _need_token()
    try:
        store.save(iid, body.investigation, body.findings, owner=get_user_id(request))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(413, str(e))
    return {"saved": iid}


@app.get("/api/investigations")
def inv_list(request: Request):
    _need_token()
    return {"items": store.items(owner=get_user_id(request))}


@app.get("/api/investigations/{iid}")
def inv_get(request: Request, iid: str = P_(pattern=r"^[a-z0-9]{3,20}$")):
    _need_token()
    try:
        r = store.get(iid, owner=get_user_id(request))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    if r is None:
        raise HTTPException(404, "Not found")
    return r


@app.delete("/api/investigations/{iid}")
def inv_del(request: Request, iid: str = P_(pattern=r"^[a-z0-9]{3,20}$")):
    _need_token()
    try:
        return {"deleted": store.delete(iid, owner=get_user_id(request))}
    except PermissionError as e:
        raise HTTPException(403, str(e))


@app.get("/api/audit")
def audit(request: Request, limit: int = 100):
    _need_token()
    return {"items": store.audit_list(max(1, min(limit, 500)), user_id=get_user_id(request))}


@app.get("/api/cases/{iid}/export")
def case_export(request: Request, iid: str = P_(pattern=r"^[a-z0-9]{3,20}$")):
    _need_token()
    try:
        r = store.get(iid, owner=get_user_id(request))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    if r is None:
        raise HTTPException(404, "Not found")
    return {
        "schema_version": 1,
        "exported_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "purpose_notice": "Authorized defensive OSINT and threat-intelligence use only; do not use for harassment, stalking, or unauthorized profiling.",
        "case": r,
    }
