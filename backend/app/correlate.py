"""Deterministic source correlation. Corroboration = same fact reported by >=2 providers AND >=2 sources; it is NOT proof of accuracy."""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit
from .username import PLATFORMS

URL_TYPES = {"web-result", "news", "github-org-candidate", "profile-found", "profile-auth-wall", "wayback-snapshot"}
TRACK = re.compile(r"^(utm_|fbclid$|gclid$|mc_|ref$|ref_src$)", re.I)
SLD = {"co", "com", "org", "net", "gov", "ac", "edu"}


def _host(u):
    try:
        return (urlsplit(u).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def reg(h):
    """Approximate registrable domain (no public-suffix list)."""
    p = h.split(".")
    if len(p) < 2:
        return h
    return ".".join(p[-3:] if len(p) >= 3 and p[-2] in SLD and len(p[-1]) == 2 else p[-2:])


def canon(u):
    try:
        p = urlsplit(u)
        q = sorted((k, v) for k, v in parse_qsl(p.query) if not TRACK.match(k))
    except ValueError:
        return u.lower()
    return f"{_host(u)}{p.path.rstrip('/')}" + (f"?{urlencode(q)}" if q else "")


SERVICE = {reg(_host(t.replace("{u}", "x"))) for t in PLATFORMS.values()} | {
    "google.com", "bing.com", "yahoo.com", "yandex.com", "brave.com", "duckduckgo.com", "archive.org", "wikidata.org", "crt.sh", "github.com",
    "gdeltproject.org", "openstreetmap.org", "dns.google", "shodan.io", "virustotal.com", "rdap.org", "wikipedia.org", "news.google.com"}


def correlate(fs):
    groups = {}
    for f in fs:
        k = ("url", canon(f.url)) if f.type in URL_TYPES and f.url else ("val", f.type, f.value.strip().lower())
        groups.setdefault(k, []).append(f)
    clusters = []
    for k, g in groups.items():
        if len(g) < 2:
            continue
        provs = sorted({f.provider for f in g})
        clusters.append({"basis": " ".join(k[1:])[:200], "ids": [f.id for f in g], "providers": provs,
                         "corroborated": len(provs) >= 2 and len({f.source for f in g}) >= 2})
    byreg = {}
    for f in fs:
        hosts = {_host(f.url)} if f.url else set()
        if f.type == "subdomain":
            hosts.add(f.value.strip().lower())
        if f.type == "official-website-claim" and (m := re.search(r"https?://\S+", f.value)):
            hosts.add(_host(m.group(0)))
        for h in filter(None, hosts):
            r = reg(h)
            if "." in r and r not in SERVICE:
                byreg.setdefault(r, []).append(f)
    links = []
    for r, g in byreg.items():
        ids = sorted({f.id for f in g})
        if len(ids) >= 2 and len({f.provider for f in g}) >= 2:
            links.append({"basis": f"shared registrable domain {r} (approximate)", "ids": ids,
                          "confidence": "Medium" if len({f.type for f in g}) >= 2 else "Low",
                          "note": "Possible relationship only; a shared domain does not prove common ownership or identity"})
    return {"clusters": clusters, "links": links}
