"""Universal Username Engine: categorized public profile discovery with official API checks where available, redirect & auth-wall detection."""
import asyncio
from urllib.parse import quote
import httpx
from .core import finding, guard

PLATFORM_META = {
    # Developer & Code
    "GitHub": {"url": "https://github.com/{u}", "cat": "developer"},
    "GitLab": {"url": "https://gitlab.com/{u}", "cat": "developer"},
    "Bitbucket": {"url": "https://bitbucket.org/{u}/", "cat": "developer"},
    "Hugging Face": {"url": "https://huggingface.co/{u}", "cat": "developer"},
    "Dev.to": {"url": "https://dev.to/{u}", "cat": "developer", "api": "https://dev.to/api/users/by_username?url={u}"},
    "Replit": {"url": "https://replit.com/@{u}", "cat": "developer"},
    "npm": {"url": "https://www.npmjs.com/~{u}", "cat": "developer"},
    "PyPI": {"url": "https://pypi.org/user/{u}/", "cat": "developer"},
    "Docker Hub": {"url": "https://hub.docker.com/u/{u}", "cat": "developer"},
    "CodePen": {"url": "https://codepen.io/{u}", "cat": "developer"},
    "Hashnode": {"url": "https://hashnode.com/@{u}", "cat": "developer"},
    "Kaggle": {"url": "https://www.kaggle.com/{u}", "cat": "developer"},
    "SourceForge": {"url": "https://sourceforge.net/u/{u}/profile/", "cat": "developer"},
    "Launchpad": {"url": "https://launchpad.net/~{u}", "cat": "developer"},
    "npmx/Gist": {"url": "https://gist.github.com/{u}", "cat": "developer"},
    "Crates.io": {"url": "https://crates.io/users/{u}", "cat": "developer"},
    # Security & CTF
    "HackerOne": {"url": "https://hackerone.com/{u}", "cat": "security"},
    "TryHackMe": {"url": "https://tryhackme.com/p/{u}", "cat": "security"},
    "Bugcrowd": {"url": "https://bugcrowd.com/{u}", "cat": "security"},
    "Keybase": {"url": "https://keybase.io/{u}", "cat": "security", "api": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"},
    # Social & Microblogging
    "Reddit": {"url": "https://www.reddit.com/user/{u}", "cat": "social"},
    "X": {"url": "https://x.com/{u}", "cat": "social"},
    "Instagram": {"url": "https://www.instagram.com/{u}/", "cat": "social"},
    "Facebook": {"url": "https://www.facebook.com/{u}", "cat": "social"},
    "LinkedIn": {"url": "https://www.linkedin.com/in/{u}", "cat": "social"},
    "Threads": {"url": "https://www.threads.net/@{u}", "cat": "social"},
    "TikTok": {"url": "https://www.tiktok.com/@{u}", "cat": "social"},
    "Snapchat": {"url": "https://www.snapchat.com/add/{u}", "cat": "social"},
    "Pinterest": {"url": "https://www.pinterest.com/{u}/", "cat": "social"},
    "Tumblr": {"url": "https://{u}.tumblr.com", "cat": "social"},
    "Bluesky": {"url": "https://bsky.app/profile/{u}.bsky.social", "cat": "social"},
    "Mastodon": {"url": "https://mastodon.social/@{u}", "cat": "social"},
    "Telegram": {"url": "https://t.me/{u}", "cat": "social"},
    "VK": {"url": "https://vk.com/{u}", "cat": "social"},
    # Publishing & Media
    "YouTube": {"url": "https://www.youtube.com/@{u}", "cat": "publishing"},
    "Twitch": {"url": "https://www.twitch.tv/{u}", "cat": "publishing"},
    "Medium": {"url": "https://medium.com/@{u}", "cat": "publishing"},
    "Substack": {"url": "https://{u}.substack.com", "cat": "publishing"},
    "Behance": {"url": "https://www.behance.net/{u}", "cat": "publishing"},
    "Dribbble": {"url": "https://dribbble.com/{u}", "cat": "publishing"},
    "SoundCloud": {"url": "https://soundcloud.com/{u}", "cat": "publishing"},
    "Vimeo": {"url": "https://vimeo.com/{u}", "cat": "publishing"},
    "Flickr": {"url": "https://www.flickr.com/people/{u}/", "cat": "publishing"},
    "DeviantArt": {"url": "https://www.deviantart.com/{u}", "cat": "publishing"},
    "Patreon": {"url": "https://www.patreon.com/{u}", "cat": "publishing"},
    "BuyMeACoffee": {"url": "https://www.buymeacoffee.com/{u}", "cat": "publishing"},
    "SlideShare": {"url": "https://www.slideshare.net/{u}", "cat": "publishing"},
    "Unsplash": {"url": "https://unsplash.com/@{u}", "cat": "publishing"},
    # Gaming & Community
    "Steam": {"url": "https://steamcommunity.com/id/{u}", "cat": "gaming"},
    "Chess.com": {"url": "https://www.chess.com/member/{u}", "cat": "gaming", "api": "https://api.chess.com/pub/player/{u}"},
    "Lichess": {"url": "https://lichess.org/@/{u}", "cat": "gaming", "api": "https://lichess.org/api/user/{u}"},
    "itch.io": {"url": "https://{u}.itch.io", "cat": "gaming"},
    "Speedrun.com": {"url": "https://www.speedrun.com/users/{u}", "cat": "gaming"},
    "MyAnimeList": {"url": "https://myanimelist.net/profile/{u}", "cat": "gaming"},
    "ProductHunt": {"url": "https://www.producthunt.com/@{u}", "cat": "community"},
    "Gravatar": {"url": "https://gravatar.com/{u}", "cat": "community"},
}

PLATFORMS = {k: v["url"] for k, v in PLATFORM_META.items()}

UA = "Mozilla/5.0 (compatible; OBSYDRA-OSINT/2.0; passive profile check)"
MARKERS = (
    "page not found", "user not found", "doesn't exist", "does not exist",
    "couldn't find", "no such user", "isn't available", "this account doesn",
    "nobody on reddit goes by that name", "sorry, that page doesn",
)
LOGIN = ("/login", "/signin", "/sign_in", "/accounts/login", "/i/flow/login", "authwall", "/checkpoint")


def judge(status: int, final_url: str, body: str) -> str:
    if status in (404, 410):
        return "not_found"
    if status in (401, 403, 429, 999):
        return "blocked"
    if status >= 500:
        return "unavailable"
    if any(m in final_url.lower() for m in LOGIN):
        return "auth_wall"
    if 200 <= status < 300:
        return "not_found" if any(m in body.lower() for m in MARKERS) else "found"
    return "unknown"


async def _one(client, sem, name, meta, user):
    u_enc = quote(user, safe="")
    url = meta["url"].replace("{u}", u_enc)
    cat = meta.get("cat", "custom")
    api_tmpl = meta.get("api")
    async with sem:
        # Prefer official unauthenticated JSON API where available and safe
        if api_tmpl:
            api_url = api_tmpl.replace("{u}", u_enc)
            try:
                r = await client.get(api_url)
                if r.status_code == 200:
                    data = r.json()
                    if name == "GitLab" and isinstance(data, list) and not data:
                        return name, url, "not_found", 404, cat, "official-api"
                    if name == "Keybase" and isinstance(data, dict) and not (data.get("them") or [None])[0]:
                        return name, url, "not_found", 404, cat, "official-api"
                    return name, url, "found", 200, cat, "official-api"
                if r.status_code in (404, 410):
                    return name, url, "not_found", r.status_code, cat, "official-api"
                # Fall back to HTML check if API rate-limited/unavailable
            except (httpx.HTTPError, ValueError):
                pass
        try:
            async with client.stream("GET", url) as r:  # single attempt, no retries, no evasion
                body = b""
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > 65536:
                        break
                state = judge(r.status_code, str(r.url), body.decode("utf-8", "ignore"))
                return name, url, state, r.status_code, cat, "direct-fetch (1 GET)"
        except (httpx.HTTPError, ValueError):
            return name, url, "error", 0, cat, "direct-fetch (1 GET)"


async def run_username(user, custom=(), transport=None, hook=guard, categories=None):
    plats = dict(PLATFORM_META)
    for c in custom:
        plats[c["name"]] = {"url": c["template"], "cat": "custom"}
    if categories:
        cat_set = set(categories)
        plats = {k: v for k, v in plats.items() if v.get("cat") in cat_set or v.get("cat") == "custom"}
    sem = asyncio.Semaphore(12)
    async with httpx.AsyncClient(
        timeout=8,
        follow_redirects=True,
        max_redirects=3,
        headers={"User-Agent": UA},
        event_hooks={"request": [hook]},
        transport=transport,
    ) as c:
        rows = await asyncio.gather(*[_one(c, sem, n, m, user) for n, m in plats.items()])
    counts, fs = {}, []
    for name, url, state, code, cat, method in rows:
        counts[state] = counts.get(state, 0) + 1
        if state == "found":
            why = (
                f"Confirmed via {name} public API. A shared username is NOT proof of the same person"
                if method == "official-api"
                else "HTTP 2xx without a 'not found' marker. Some sites return 200 for missing users, and a shared username is NOT proof of the same person"
            )
            f = finding("profile-found", f"{name}: {url}", name, url, "users", "Observed", "High" if method == "official-api" else "Medium", why, method)
            f["category"] = cat
            fs.append(f)
        elif state == "auth_wall":
            f = finding("profile-auth-wall", f"{name}: {url}", name, url, "users", "Unverified", "Low",
                        "Redirected to a login wall. Not bypassed — existence unknown", method)
            f["category"] = cat
            fs.append(f)
        elif state != "not_found":
            f = finding("profile-unchecked", f"{name}: {state} (HTTP {code})", name, url, "users", "Unavailable", "Low",
                        "Platform blocked, rate-limited, unreachable or ambiguous; this is not evidence of absence", method)
            f["category"] = cat
            fs.append(f)
    return {"findings": fs, "summary": {"checked": len(rows), **counts}}
