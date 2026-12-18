"""Deterministic search-gap analysis: no AI, no invented findings."""
AUTO = {
    "domain": [
        ("DNS records", ("dns",), []),
        ("Registration (RDAP)", ("rdap",), []),
        ("Certificate subdomains", ("crt",), ["site:*.{v} -www.{v}"]),
        ("Archived history", ("wayback",), ['site:web.archive.org "{v}"']),
        ("Hosting exposure index", ("internetdb", "shodan", "censys"), []),
        ("Reputation", ("vt",), []),
    ],
    "ip": [
        ("Network registration (RDAP)", ("rdap",), []),
        ("Reverse DNS (PTR)", ("dns",), ['"{v}"']),
        ("Exposure & services", ("internetdb", "shodan", "censys"), ['"{v}" port OR service']),
        ("Reputation", ("vt",), []),
    ],
    "email": [
        ("Mail posture (MX/SPF/DMARC)", ("mail",), []),
        ("Public profile hash", ("gravatar",), ['"{v}"']),
    ],
    "company": [
        ("Entity & official site", ("wd",), ['"{v}" official site', '"{v}" about us']),
        ("News coverage", ("gdelt",), ['"{v}" news']),
        ("GitHub organisation", ("gho",), ['site:github.com "{v}"']),
    ],
    "username": [
        ("Profile checks", ("users",), []),
        ("GitHub account", ("ghu",), []),
    ],
}

MANUAL = {
    "domain": [
        ("Public documents", ["site:{v} (filetype:pdf OR filetype:xlsx)"]),
        ("Code & paste mentions", ['"{v}" site:github.com', '"{v}" site:pastebin.com']),
        ("Mentions elsewhere", ['"{v}" -site:{v}']),
    ],
    "ip": [
        ("Historical DNS & mentions", ['"{v}"', '"{v}" site:shodan.io OR site:censys.io']),
        ("Threat & abuse feeds", ['"{v}" site:abuseipdb.com OR site:virustotal.com']),
    ],
    "email": [
        ("Public mentions & code", ['"{v}"', '"{v}" site:github.com OR site:pastebin.com']),
        ("Domain & breach posture", ['"{v}"']),
    ],
    "company": [
        ("Registry & filings", ['"{v}" company registration', '"{v}" annual report']),
        ("Leadership & press", ['"{v}" (CEO OR founder OR announces)']),
        ("Official social accounts", ['"{v}" (linkedin OR twitter OR facebook) official']),
    ],
    "username": [
        ("Other platforms & forums", ['"{v}" -site:github.com']),
        ("Code & writing", ['"{v}" (github OR gitlab OR medium)']),
    ],
}


def gaps(typ, value, providers):
    typ = "company" if typ == "query" else typ
    out = []
    for cat, ids, qs in AUTO.get(typ, []):
        st = [providers.get(i, "not run") for i in ids]
        if not {"ok", "empty"} & set(st):
            out.append({"category": cat, "reason": "; ".join(f"{i}: {s}" for i, s in zip(ids, st)), "queries": [q.replace("{v}", value) for q in qs]})
    for cat, qs in MANUAL.get(typ, []):
        out.append({"category": cat, "reason": "not covered by any automated provider", "queries": [q.replace("{v}", value) for q in qs]})
    return out
