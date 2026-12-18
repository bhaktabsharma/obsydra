from urllib.parse import urlsplit
import httpx
from .core import finding, prov

WD = "https://www.wikidata.org/w/api.php"


async def _wd(c, name, doms):
    r = await c.get(WD, params={"action": "wbsearchentities", "search": name, "language": "en", "format": "json", "limit": 5, "type": "item"})
    r.raise_for_status()
    items = r.json().get("search", [])
    fs = [finding("company-entity-candidate", f"{i.get('label', '?')} — {i.get('description', 'no description')}", "Wikidata",
                  f"https://www.wikidata.org/wiki/{i['id']}", "wd", "Unverified", "Low", "Name match only; similarly named entities are NOT merged") for i in items]
    if items:
        r = await c.get(WD, params={"action": "wbgetentities", "ids": "|".join(i["id"] for i in items), "props": "claims", "format": "json"})
        r.raise_for_status()
        for qid, e in r.json().get("entities", {}).items():
            for cl in e.get("claims", {}).get("P856", []):
                url = cl.get("mainsnak", {}).get("datavalue", {}).get("value")
                if isinstance(url, str) and url.startswith("http"):
                    fs.append(finding("official-website-claim", f"{qid}: {url}", "Wikidata", f"https://www.wikidata.org/wiki/{qid}", "wd", "Unverified", "Medium",
                                      "Claim recorded in Wikidata; confirm by visiting the site and matching other identifiers"))
                    if host := urlsplit(url).hostname:
                        doms.append(host)
    return fs


async def _gd(c, name):
    r = await c.get("https://api.gdeltproject.org/api/v2/doc/doc", params={"query": f'"{name}"', "mode": "artlist", "maxrecords": 15, "format": "json", "sort": "datedesc"})
    r.raise_for_status()
    return [finding("news", f"{a['title']} ({a['domain']}, {a['seendate']})", a["domain"], a["url"], "gdelt", "Unverified", "Low",
                    "Keyword match; relevance and entity identity unconfirmed") for a in r.json().get("articles", [])]


async def _gh(c, name, token):
    h = {"Authorization": f"Bearer {token}"} if token else {}
    r = await c.get("https://api.github.com/search/users", params={"q": f"{name} type:org", "per_page": 8}, headers=h)
    r.raise_for_status()
    return [finding("github-org-candidate", o["login"], "GitHub API", o["html_url"], "gho", "Unverified", "Low",
                    "Name match only — confirm the org belongs to the target via its website/domain") for o in r.json().get("items", [])]


async def run_company(name, skip, env, transport=None):
    doms = []
    async with httpx.AsyncClient(timeout=12, follow_redirects=True, transport=transport, headers={"User-Agent": "OBSYDRA-OSINT/0.3"}) as c:
        rows = await __import__("asyncio").gather(prov("wd", lambda: _wd(c, name, doms), skip), prov("gdelt", lambda: _gd(c, name), skip),
                                                  prov("gho", lambda: _gh(c, name, env.get("GITHUB_TOKEN")), skip))
    return {"findings": [f for _, _, fs in rows for f in fs], "providers": {p: s for p, s, _ in rows},
            "suggested_domains": list(dict.fromkeys(doms))}
