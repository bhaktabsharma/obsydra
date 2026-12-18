"""Modular Search Intelligence: Brave, Google CSE, Bing, Yandex, News (GDELT + APIs), Image search, fallback, deduplication, and relevance ranking."""
import asyncio, re
from urllib.parse import quote_plus, urlsplit
import httpx
from .core import finding

HANDOFF_ONLY = {
    "bing": "Bing Search API requires BING_API_KEY (or use the handoff link)",
    "yahoo": "No public search API; use the handoff link",
    "yandex": "Yandex Search API requires YANDEX_API_KEY & YANDEX_FOLDER_ID (or use the handoff link)",
    "duckduckgo": "No official search API; use the handoff link",
}

SEARCH_PROVIDERS = {
    "brave": {"name": "Brave Search", "types": ["web", "news", "image"], "handoff": "https://search.brave.com/search?q={q}"},
    "google": {"name": "Google Custom Search", "types": ["web", "image"], "handoff": "https://www.google.com/search?q={q}"},
    "bing": {"name": "Bing Search", "types": ["web", "news", "image"], "handoff": "https://www.bing.com/search?q={q}"},
    "yahoo": {"name": "Yahoo Search", "types": ["web"], "handoff": "https://search.yahoo.com/search?p={q}"},
    "yandex": {"name": "Yandex Search", "types": ["web", "image"], "handoff": "https://yandex.com/search/?text={q}"},
    "duckduckgo": {"name": "DuckDuckGo", "types": ["web"], "handoff": "https://duckduckgo.com/?q={q}"},
    "news": {"name": "GDELT / News", "types": ["news"], "handoff": "https://news.google.com/search?q={q}"},
    "image": {"name": "Visual / Image Search", "types": ["image"], "handoff": "https://www.google.com/search?tbm=isch&q={q}"},
}


async def _brave(c, q, key, search_type="web"):
    endpoint = {
        "web": "https://api.search.brave.com/res/v1/web/search",
        "news": "https://api.search.brave.com/res/v1/news/search",
        "image": "https://api.search.brave.com/res/v1/images/search",
    }.get(search_type, "https://api.search.brave.com/res/v1/web/search")
    r = await c.get(endpoint, params={"q": q, "count": 10}, headers={"X-Subscription-Token": key, "Accept": "application/json"})
    r.raise_for_status()
    j = r.json()
    if search_type == "news":
        items = j.get("results", [])
        return [(x.get("title", ""), x.get("url", ""), x.get("description", "")) for x in items]
    if search_type == "image":
        items = j.get("results", [])
        return [(x.get("title", "Image result"), x.get("url", ""), x.get("source", "")) for x in items]
    return [(x["title"], x["url"], x.get("description", "")) for x in j.get("web", {}).get("results", [])]


async def _google(c, q, key, cx, search_type="web"):
    params = {"key": key, "cx": cx, "q": q, "num": 10}
    if search_type == "image":
        params["searchType"] = "image"
    r = await c.get("https://www.googleapis.com/customsearch/v1", params=params)
    r.raise_for_status()
    return [(x["title"], x["link"], x.get("snippet", "")) for x in r.json().get("items", [])]


async def _bing(c, q, key, search_type="web"):
    ep = "https://api.bing.microsoft.com/v7.0/news/search" if search_type == "news" else (
        "https://api.bing.microsoft.com/v7.0/images/search" if search_type == "image" else "https://api.bing.microsoft.com/v7.0/search"
    )
    r = await c.get(ep, params={"q": q, "count": 10}, headers={"Ocp-Apim-Subscription-Key": key})
    r.raise_for_status()
    j = r.json()
    if search_type in ("news", "image"):
        return [(x.get("name", ""), x.get("url") or x.get("contentUrl", ""), x.get("description", "")) for x in j.get("value", [])]
    return [(x.get("name", ""), x.get("url", ""), x.get("snippet", "")) for x in j.get("webPages", {}).get("value", [])]


async def _gdelt_news(c, q):
    r = await c.get(
        "https://api.gdeltproject.org/api/v2/doc/doc",
        params={"query": f'"{q}"', "mode": "artlist", "maxrecords": 15, "format": "json", "sort": "datedesc"},
    )
    r.raise_for_status()
    return [(a.get("title", ""), a.get("url", ""), f"{a.get('domain', '')} ({a.get('seendate', '')})") for a in r.json().get("articles", [])]


def _canon_url(u: str) -> str:
    try:
        p = urlsplit(u.strip())
        return f"{(p.hostname or '').lower().removeprefix('www.')}{p.path.rstrip('/')}?{p.query}".rstrip("?")
    except ValueError:
        return u.lower()


def _score_relevance(q: str, title: str, snippet: str) -> float:
    terms = [t for t in re.findall(r"[a-z0-9]{2,}", q.lower())]
    if not terms:
        return 0.5
    text = f"{title} {snippet}".lower()
    hits = sum(1 for t in terms if t in text)
    return round(hits / len(terms), 2)


async def run_search(q, engines, env, transport=None, search_type="web", fallback=True):
    prov, raw_fs = {}, []
    async with httpx.AsyncClient(timeout=10, transport=transport) as c:
        for e in engines:
            try:
                if e == "brave":
                    if not env.get("BRAVE_API_KEY"):
                        prov[e] = {"status": "not_configured"}
                        continue
                    rows = await _brave(c, q, env["BRAVE_API_KEY"], search_type)
                elif e == "google":
                    if not (env.get("GOOGLE_CSE_KEY") and env.get("GOOGLE_CSE_CX")):
                        prov[e] = {"status": "not_configured"}
                        continue
                    rows = await _google(c, q, env["GOOGLE_CSE_KEY"], env["GOOGLE_CSE_CX"], search_type)
                elif e == "bing":
                    if not env.get("BING_API_KEY"):
                        prov[e] = {"status": "not_configured"}
                        continue
                    rows = await _bing(c, q, env["BING_API_KEY"], search_type)
                elif e == "news":
                    rows = await _gdelt_news(c, q)
                elif e in ("yahoo", "duckduckgo", "yandex"):
                    prov[e] = {"status": "unavailable", "detail": HANDOFF_ONLY.get(e, "No API configured")}
                    continue
                else:
                    prov[e] = {"status": "not_configured"}
                    continue

                prov[e] = {"status": "ok", "count": len(rows)}
                ftype = "news" if search_type == "news" or e == "news" else ("image-result" if search_type == "image" else "web-result")
                for t, u, s in rows:
                    if not u:
                        continue
                    rel = _score_relevance(q, t, s)
                    f = finding(
                        ftype,
                        f"{t} — {s[:200]}" if s else t,
                        e.capitalize(),
                        u,
                        "srch",
                        "Unverified",
                        "Medium" if rel >= 0.6 else "Low",
                        f"Search-engine hit for '{q}' (relevance {rel}); relevance and entity identity unconfirmed",
                    )
                    f["relevance"] = rel
                    raw_fs.append(f)
            except httpx.HTTPStatusError as x:  # never echo URL: it may contain API key
                prov[e] = {"status": "failed", "detail": f"HTTP {x.response.status_code}"}
            except (httpx.HTTPError, KeyError, ValueError):
                prov[e] = {"status": "failed", "detail": "request error"}

        # Automatic fallback to GDELT news or other configured engine if all requested failed and fallback=True
        if fallback and not raw_fs and any(v["status"] == "failed" for v in prov.values()):
            if "brave" not in prov and env.get("BRAVE_API_KEY"):
                try:
                    rows = await _brave(c, q, env["BRAVE_API_KEY"], search_type)
                    prov["brave_fallback"] = {"status": "ok", "count": len(rows)}
                    for t, u, s in rows:
                        raw_fs.append(finding("web-result", f"{t} — {s[:200]}", "Brave (fallback)", u, "srch", "Unverified", "Low", "Automatic fallback search hit"))
                except (httpx.HTTPError, KeyError, ValueError):
                    prov["brave_fallback"] = {"status": "failed", "detail": "fallback failed"}

    # Deduplicate by canonical URL while preserving highest relevance
    seen = {}
    for f in raw_fs:
        cu = _canon_url(f["url"])
        if cu not in seen:
            seen[cu] = f
        else:
            existing = seen[cu]
            if f["source"] not in existing["source"]:
                existing["source"] = f"{existing['source']} + {f['source']}"
                existing["conf"] = "Medium"
    deduped = sorted(seen.values(), key=lambda x: x.get("relevance", 0), reverse=True)
    handoffs = {k: v["handoff"].replace("{q}", quote_plus(q)) for k, v in SEARCH_PROVIDERS.items()}
    return {
        "findings": deduped,
        "providers": prov,
        "handoff_only": HANDOFF_ONLY,
        "handoffs": handoffs,
        "coverage": {
            "raw_count": len(raw_fs),
            "deduped_count": len(deduped),
            "succeeded": sum(1 for v in prov.values() if v["status"] == "ok"),
            "total_requested": len(engines),
        },
    }


_RANK = {"ok": 3, "failed": 2, "unavailable": 1, "not_configured": 1}


async def run_expand(queries, engines, env, transport=None, delay=1.1):
    """Run gap queries through configured search APIs (bounded: callers cap queries at 6; delay respects 1 req/s plans)."""
    fs, eng, ran = [], {}, 0
    for i, q in enumerate(queries):
        if i:
            await asyncio.sleep(delay)
        r = await run_search(q["query"], engines, env, transport, fallback=False)
        ran += 1
        for f in r["findings"]:
            f["why"] = f"Gap query '{q['category']}': {q['query']}. " + f["why"]
        fs += r["findings"]
        for e, st in r["providers"].items():
            cur = eng.setdefault(e, {"status": st["status"], "count": 0})
            cur["count"] += st.get("count", 0)
            if _RANK.get(st["status"], 0) > _RANK.get(cur["status"], 0):
                cur["status"] = st["status"]
            if st["status"] == "failed":
                cur["detail"] = st.get("detail")
        if all(s["status"] in ("not_configured", "unavailable") for s in r["providers"].values()):
            break
    top = max((e["status"] for e in eng.values()), key=lambda s: _RANK.get(s, 0), default="not_configured")
    agg = {"status": top, "count": len(fs), **({"detail": next((e.get("detail") for e in eng.values() if e.get("detail")), None)} if top == "failed" else {})}
    return {"findings": fs, "providers": {"srch": agg}, "engines": eng, "queries_run": ran}
