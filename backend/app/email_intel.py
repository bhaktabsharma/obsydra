"""Passive email intelligence: syntax, domain DNS mail posture (MX, SPF, DMARC, MTA-STS, BIMI) & Gravatar profile lookup."""
import asyncio, hashlib
import httpx
from .core import finding, prov

UA = "Mozilla/5.0 (compatible; OBSYDRA-OSINT/2.0; passive recon)"


async def _doh(c, name: str, rtype: str):
    r = await c.get("https://dns.google/resolve", params={"name": name, "type": rtype})
    r.raise_for_status()
    return r.json().get("Answer", []), f"https://dns.google/resolve?name={name}&type={rtype}"


async def _mail_posture(c, email: str):
    domain = email.split("@", 1)[1].lower()
    fs = [
        finding("email-syntax", f"Syntactically valid: {email}", "Local validation", "", "mail", "Observed", "High", "Pattern check only; does not prove the mailbox exists"),
        finding("email-domain", domain, "Local parsing", "", "mail"),
    ]
    (mx, mx_u), (tx, tx_u), (dm, dm_u), (ms, ms_u), (bm, bm_u) = await asyncio.gather(
        _doh(c, domain, "MX"),
        _doh(c, domain, "TXT"),
        _doh(c, f"_dmarc.{domain}", "TXT"),
        _doh(c, f"_mta-sts.{domain}", "TXT"),
        _doh(c, f"default._bimi.{domain}", "TXT"),
    )
    for a in mx:
        if a.get("type") == 15:
            fs.append(finding("email-mx", a["data"], "Google DoH", mx_u, "mail"))
    spf = [a["data"] for a in tx if "v=spf1" in a.get("data", "").lower()]
    fs.append(finding("email-spf", spf[0] if spf else "No SPF record found", "Google DoH", tx_u, "mail"))
    dmarc = [a["data"] for a in dm if "v=dmarc1" in a.get("data", "").lower()]
    fs.append(finding("email-dmarc", dmarc[0] if dmarc else "No DMARC record found", "Google DoH", dm_u, "mail"))
    for a in ms:
        if "v=stsv1" in a.get("data", "").lower():
            fs.append(finding("email-mta-sts", a["data"], "Google DoH", ms_u, "mail"))
    for a in bm:
        if "v=bimi1" in a.get("data", "").lower():
            fs.append(finding("email-bimi", a["data"], "Google DoH", bm_u, "mail"))
    return fs


async def _gravatar(c, email: str):
    h = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    u = f"https://gravatar.com/{h}.json"
    r = await c.get(u)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    entry = (r.json().get("entry") or [{}])[0]
    name = entry.get("displayName") or entry.get("preferredUsername") or h
    profile_url = entry.get("profileUrl") or f"https://gravatar.com/{h}"
    return [finding("gravatar-profile", f"{name} ({profile_url})", "Gravatar", profile_url, "gravatar", "Observed", "Medium", "Public Gravatar profile matching SHA-256 of email")]


async def run_email(email: str, skip: set, env: dict, transport=None):
    async with httpx.AsyncClient(timeout=12, follow_redirects=True, transport=transport, headers={"User-Agent": UA}) as c:
        rows = await asyncio.gather(
            prov("mail", lambda: _mail_posture(c, email), skip),
            prov("gravatar", lambda: _gravatar(c, email), skip),
        )
    return {"findings": [f for _, _, fs in rows for f in fs], "providers": {p: s for p, s, _ in rows}}
