import type { TargetType } from '../types';

export const SEARCH_ENGINES: Array<[string, string]> = [
  ['Google', 'https://www.google.com/search?q='],
  ['Bing', 'https://www.bing.com/search?q='],
  ['Yahoo', 'https://search.yahoo.com/search?p='],
  ['Yandex', 'https://yandex.com/search/?text='],
  ['Brave', 'https://search.brave.com/search?q='],
  ['DuckDuckGo', 'https://duckduckgo.com/?q='],
  ['Google News', 'https://news.google.com/search?q='],
];

export const USERNAME_TEMPLATES: Array<[string, string, string]> = [
  ['GitHub', 'https://github.com/{u}', 'developer'],
  ['GitLab', 'https://gitlab.com/{u}', 'developer'],
  ['Bitbucket', 'https://bitbucket.org/{u}/', 'developer'],
  ['Hugging Face', 'https://huggingface.co/{u}', 'developer'],
  ['Dev.to', 'https://dev.to/{u}', 'developer'],
  ['Replit', 'https://replit.com/@{u}', 'developer'],
  ['npm', 'https://www.npmjs.com/~{u}', 'developer'],
  ['PyPI', 'https://pypi.org/user/{u}/', 'developer'],
  ['Docker Hub', 'https://hub.docker.com/u/{u}', 'developer'],
  ['CodePen', 'https://codepen.io/{u}', 'developer'],
  ['Hashnode', 'https://hashnode.com/@{u}', 'developer'],
  ['Kaggle', 'https://www.kaggle.com/{u}', 'developer'],
  ['HackerOne', 'https://hackerone.com/{u}', 'security'],
  ['TryHackMe', 'https://tryhackme.com/p/{u}', 'security'],
  ['Bugcrowd', 'https://bugcrowd.com/{u}', 'security'],
  ['Keybase', 'https://keybase.io/{u}', 'security'],
  ['Reddit', 'https://www.reddit.com/user/{u}', 'social'],
  ['X', 'https://x.com/{u}', 'social'],
  ['Instagram', 'https://www.instagram.com/{u}/', 'social'],
  ['Facebook', 'https://www.facebook.com/{u}', 'social'],
  ['LinkedIn', 'https://www.linkedin.com/in/{u}', 'social'],
  ['Threads', 'https://www.threads.net/@{u}', 'social'],
  ['TikTok', 'https://www.tiktok.com/@{u}', 'social'],
  ['Bluesky', 'https://bsky.app/profile/{u}.bsky.social', 'social'],
  ['Mastodon', 'https://mastodon.social/@{u}', 'social'],
  ['Telegram', 'https://t.me/{u}', 'social'],
  ['YouTube', 'https://www.youtube.com/@{u}', 'publishing'],
  ['Twitch', 'https://www.twitch.tv/{u}', 'publishing'],
  ['Medium', 'https://medium.com/@{u}', 'publishing'],
  ['Substack', 'https://{u}.substack.com', 'publishing'],
  ['Behance', 'https://www.behance.net/{u}', 'publishing'],
  ['Dribbble', 'https://dribbble.com/{u}', 'publishing'],
  ['SoundCloud', 'https://soundcloud.com/{u}', 'publishing'],
  ['Vimeo', 'https://vimeo.com/{u}', 'publishing'],
  ['Steam', 'https://steamcommunity.com/id/{u}', 'gaming'],
  ['Chess.com', 'https://www.chess.com/member/{u}', 'gaming'],
  ['Lichess', 'https://lichess.org/@/{u}', 'gaming'],
  ['itch.io', 'https://{u}.itch.io', 'gaming'],
];

export function buildDorks(type: TargetType, value: string): Array<[string, string]> {
  if (type === 'domain') {
    return [
      ['Indexed pages', `site:${value}`],
      ['Public documents', `site:${value} (filetype:pdf OR filetype:docx OR filetype:xlsx)`],
      ['Login / admin pages', `site:${value} (inurl:login OR inurl:admin)`],
      ['Mentions elsewhere', `"${value}" -site:${value}`],
      ['Config / backup exposure', `site:${value} (ext:env OR ext:bak OR ext:sql OR ext:log)`],
    ];
  }
  if (type === 'username') {
    return [
      ['Exact handle', `"${value}"`],
      ['Handle + profile', `"${value}" (profile OR user OR about)`],
      ['Code & packages', `"${value}" (site:github.com OR site:gitlab.com OR site:npmjs.com)`],
    ];
  }
  if (type === 'ip') {
    return [
      ['Exact IP mentions', `"${value}"`],
      ['Shodan / Censys', `"${value}" (site:shodan.io OR site:censys.io)`],
    ];
  }
  if (type === 'email') {
    return [
      ['Exact email', `"${value}"`],
      ['Code / paste mentions', `"${value}" (site:github.com OR site:pastebin.com)`],
    ];
  }
  if (type === 'company' || type === 'query') {
    return [
      ['Exact phrase', `"${value}"`],
      ['Official site', `"${value}" (official OR about OR contact)`],
      ['Filings / registry', `"${value}" ("annual report" OR registry OR incorporation)`],
      ['Press & news', `"${value}" (announces OR launches OR acquires)`],
    ];
  }
  return [['Exact match', `"${value}"`]];
}

export function buildSpecialistTools(type: TargetType, value: string): Array<[string, string]> {
  const E = encodeURIComponent;
  const map: Record<string, Array<[string, string]>> = {
    domain: [
      ['Shodan', `https://www.shodan.io/search?query=hostname:${E(value)}`],
      ['Censys', `https://search.censys.io/search?q=${E(value)}`],
      ['VirusTotal', `https://www.virustotal.com/gui/domain/${E(value)}`],
      ['urlscan.io', `https://urlscan.io/search/#domain:${E(value)}`],
      ['SecurityTrails', `https://securitytrails.com/domain/${E(value)}/dns`],
      ['Wayback Machine', `https://web.archive.org/web/*/${E(value)}*`],
      ['GitHub Code', `https://github.com/search?q=${E(`"${value}"`)}&type=code`],
    ],
    ip: [
      ['Shodan Host', `https://www.shodan.io/host/${E(value)}`],
      ['Censys Host', `https://search.censys.io/hosts/${E(value)}`],
      ['AbuseIPDB', `https://www.abuseipdb.com/check/${E(value)}`],
      ['GreyNoise', `https://viz.greynoise.io/ip/${E(value)}`],
      ['VirusTotal IP', `https://www.virustotal.com/gui/ip-address/${E(value)}`],
    ],
    email: [
      ['Have I Been Pwned', `https://haveibeenpwned.com/account/${E(value)}`],
      ['GitHub Code', `https://github.com/search?q=${E(`"${value}"`)}&type=code`],
    ],
    username: [
      ['Keybase', `https://keybase.io/${E(value)}`],
      ['GitHub', `https://github.com/${E(value)}`],
    ],
    company: [
      ['OpenCorporates', `https://opencorporates.com/companies?q=${E(value)}`],
      ['SEC EDGAR', `https://www.sec.gov/edgar/search/#/q=${E(value)}`],
      ['GitHub Orgs', `https://github.com/search?q=${E(value)}&type=users`],
      ['Google News', `https://news.google.com/search?q=${E(value)}`],
    ],
    query: [
      ['OpenCorporates', `https://opencorporates.com/companies?q=${E(value)}`],
      ['Google News', `https://news.google.com/search?q=${E(value)}`],
    ],
    image: [
      ['Google Lens', 'https://lens.google.com/'],
      ['TinEye', 'https://tineye.com/'],
      ['Yandex Images', 'https://yandex.com/images/'],
      ['Bing Visual Search', 'https://www.bing.com/visualsearch'],
    ],
  };
  return map[type] || [];
}
