import base64
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import feedparser
from google import genai
from pydantic import BaseModel, Field

FEEDS = [
    # --- UK National Security, Public Sector & Cyber Advisories ---
    "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "https://digital.nhs.uk/feed/cyber-alerts-feed.xml",
    "https://gds.blog.gov.uk/feed/",
    "https://technology.blog.gov.uk/feed/",
    "https://www.cisa.gov/cybersecurity-advisories/all.xml",

    # --- BleepingComputer, Security & Vulnerability Tracking ---
    "https://www.bleepingcomputer.com/feed/",
    "https://www.bleepingcomputer.com/forum45.xml",
    "https://api.msrc.microsoft.com/update-guide/rss",
    "https://www.microsoft.com/en-us/security/blog/feed/",

    # --- Microsoft 365, Windows 365, Outages & Roadmap ---
    "https://status.cloud.microsoft/api/feed/mac",
    "https://www.microsoft.com/releasecommunications/api/v2/m365/rss/",
    "https://www.microsoft.com/en-us/microsoft-365/RoadmapFeatureRSS",
    "https://www.microsoft.com/releasecommunications/api/v2/azure/rss",
    "https://techcommunity.microsoft.com/gxcuf89792/rss/board?board.id=Microsoft-Security-Baselines",

    # --- Windows Update, Autopilot, OOBE & Endpoint Specialists ---
    "https://www.windowslatest.com/feed/",
    "https://patchmypc.com/blog/feed/",
    "https://call4cloud.nl/feed/",
    "https://oofhours.com/feed/",
    "https://petervanderwoude.nl/feed/",
    "https://deploymentresearch.com/feed/",
    "https://garytown.com/feed/",
    "https://adamtheautomator.com/feed/",
    "https://4sysops.com/feed/",

    # --- Community Early Warning (Outages, OOBE, Intune Bugs) ---
    "https://www.reddit.com/r/Intune/hot/.rss",
    "https://www.reddit.com/r/sysadmin/top/.rss?t=day",

    # --- Microsoft Entra & Learn Release Notes ---
    "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=microsoft-entra-blog",
    "https://entra.news/feed",
    "https://learn.microsoft.com/api/search/rss?search=%22Windows%2011%22%20%22known%20issues%22&locale=en-us",
    "https://learn.microsoft.com/api/search/rss?search=%22Microsoft%20Intune%22%20%22what%27s%20new%22&locale=en-us",
    "https://learn.microsoft.com/api/search/rss?search=%22Windows%20365%22&locale=en-us",

    # --- Apple, Jamf & Android ---
    "https://www.apple.com/newsroom/rss-feed.rss",
    "https://www.jamf.com/blog/rss/",
    "https://developer.jamf.com/jamf-pro/changelog.rss",
    "https://macmule.com/feed/",
    "https://developer.android.com/blog/atom.xml",
    "https://developer.android.com/feeds/androidx-release-notes.xml",

    # --- Additional Enterprise, Hardware & Interesting Tech RSS ---
    "https://www.computerworld.com/feed/",
    "https://www.siliconrepublic.com/feed",
    "https://feeds.arstechnica.com/arstechnica/index?format=xml",
    "https://feeds.feedburner.com/ServeTheHome",
    "https://www.osnews.com/files/recent.xml",
    "https://stackoverflow.blog/feed/atom/",
    "https://rss.slashdot.org/Slashdot/slashdot",
    "https://feeds.feedburner.com/PowershellMagazine",
]

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HN_TOP_STORIES_URL = "https://hacker-news.firebaseio.com/v0/topstories.json"
HN_ITEM_URL_TEMPLATE = "https://hacker-news.firebaseio.com/v0/item/{item_id}.json"

HTML_OUT_FILE = Path("daily_broadsheet.html")
MAX_ITEMS_PER_FEED = 3
MAX_TOTAL_ITEMS = 90
MAX_KEV_ITEMS = 8
MAX_HN_ITEMS = 8
MODEL = "gemini-3.5-flash-lite"


class BriefingCard(BaseModel):
    priority: str = Field(description="One of: P1, P2, P3, P4")
    category: str = Field(
        description="One of: UK/NCSC, Windows/OOBE, Intune/Entra, Apple/Jamf, Android, Security, Industry"
    )
    headline: str = Field(description="Crisp, factual technical headline")
    source: str = Field(description="Publication or feed name")
    url: str = Field(description="Exact URL from input item")
    published: str = Field(default="", description="Short date string if available")
    synopsis: str = Field(
        description="2-3 concise sentences explaining what happened and which builds/versions/platforms are affected"
    )
    technical_notes: str = Field(
        description="2-3 concise sentences of extra technical context, error codes, affected components, or rollout details from the feed item"
    )
    action: str = Field(
        description="1 concise sentence: fix/KB/workaround status, or 'Monitor — no fix reported yet.'"
    )


class BriefingEdition(BaseModel):
    title: str = Field(default="UK Endpoint & IT Ops Briefing")
    subtitle: str = Field(
        default="Priority-ranked outages, update issues, OOBE/MDM releases & UK cyber advisories"
    )
    cards: list[BriefingCard] = Field(default_factory=list)


def fetch_url_text(url: str) -> str:
    req = Request(
        url,
        headers={
            "User-Agent": "UKAdminBriefing/2.3 (endpoint-ops-digest; +https://github.com)",
            "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/xml, */*",
        },
    )
    with urlopen(req, timeout=15) as resp:
        return resp.read().decode("utf-8", errors="replace")


def collect_items() -> list[dict]:
    items = []
    for url in FEEDS:
        if len(items) >= MAX_TOTAL_ITEMS:
            break
        try:
            raw_xml = fetch_url_text(url)
            parsed = feedparser.parse(raw_xml)
        except Exception as exc:
            print(f"[skip] {url} -> {exc}")
            continue

        entries = getattr(parsed, "entries", []) or []
        source_title = (parsed.feed.get("title") or url).strip()
        if not entries:
            print(f"[skip] {url} -> no RSS/Atom entries found")
            continue

        print(f"[ok]   {source_title} ({len(entries)} entries)")
        for entry in entries[:MAX_ITEMS_PER_FEED]:
            if len(items) >= MAX_TOTAL_ITEMS:
                break
            items.append({
                "source": source_title,
                "title": (entry.get("title") or "Untitled").strip(),
                "link": (entry.get("link") or "").strip(),
                "published": (entry.get("published") or entry.get("updated") or "").strip(),
                "summary": (entry.get("summary") or entry.get("description") or "").strip()[:550],
            })
    return items


def collect_cisa_kev(limit: int = MAX_KEV_ITEMS) -> list[dict]:
    kev_items = []
    try:
        payload = json.loads(fetch_url_text(CISA_KEV_JSON_URL))
        vulns = payload.get("vulnerabilities") or []
        vulns_sorted = sorted(
            vulns, key=lambda v: str(v.get("dateAdded") or ""), reverse=True
        )
        for v in vulns_sorted[:limit]:
            cve_id = (v.get("cveID") or "").strip()
            vendor = (v.get("vendorProject") or "").strip()
            product = (v.get("product") or "").strip()
            name = (v.get("vulnerabilityName") or cve_id).strip()
            desc = (v.get("shortDescription") or "").strip()
            action = (v.get("requiredAction") or "").strip()
            due = (v.get("dueDate") or "").strip()
            added = (v.get("dateAdded") or "").strip()
            ransomware = (v.get("knownRansomwareCampaignUse") or "").strip()
            notes_raw = (v.get("notes") or "").strip()
            link = ""
            for token in notes_raw.split():
                if token.startswith(("https://", "http://")):
                    link = token.rstrip(";,")
                    break
            if not link and cve_id:
                link = f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

            summary_parts = [
                f"{cve_id} ({vendor} {product}): {desc}",
                f"Required action: {action}" if action else "",
                f"Due: {due}" if due else "",
                f"Ransomware use: {ransomware}" if ransomware else "",
            ]
            kev_items.append({
                "source": "CISA KEV",
                "title": f"{cve_id} — {name}".strip(" —"),
                "link": link,
                "published": added,
                "summary": " | ".join(p for p in summary_parts if p)[:550],
            })
        print(f"[ok]   CISA KEV JSON ({len(kev_items)} recent entries)")
    except Exception as exc:
        print(f"[skip] CISA KEV JSON -> {exc}")
    return kev_items


def collect_hacker_news(limit: int = MAX_HN_ITEMS) -> list[dict]:
    hn_items = []
    try:
        story_ids = json.loads(fetch_url_text(HN_TOP_STORIES_URL))
        for story_id in story_ids[: limit * 2]:
            if len(hn_items) >= limit:
                break
            story = json.loads(
                fetch_url_text(HN_ITEM_URL_TEMPLATE.format(item_id=story_id))
            )
            if not story or story.get("type") != "story" or not story.get("title"):
                continue
            link = (
                story.get("url")
                or f"https://news.ycombinator.com/item?id={story_id}"
            ).strip()
            hn_items.append({
                "source": "Hacker News",
                "title": story["title"].strip(),
                "link": link,
                "published": "",
                "summary": (
                    f"HN Score: {story.get('score', 0)} · "
                    f"Comments: {story.get('descendants', 0)} · "
                    f"Discussion: https://news.ycombinator.com/item?id={story_id}"
                )[:550],
            })
        print(f"[ok]   Hacker News JSON ({len(hn_items)} stories)")
    except Exception as exc:
        print(f"[skip] Hacker News JSON -> {exc}")
    return hn_items


def generate_briefing(items: list[dict], dateline: str) -> BriefingEdition:
    client = genai.Client()
    prompt = f"""You are a senior UK enterprise & public-sector endpoint-management engineer.
Date: {dateline}

Triage the RSS and JSON feed items below into a structured BriefingEdition JSON object.
Rules:
1. Drop duplicates and low-value fluff. Keep the highest-signal technical items, operational alerts, and interesting hardware/systems stories.
2. Assign `priority`:
   - P1: Active service outages, broken Windows updates, OOBE/Autopilot blockers, actively exploited vulnerabilities (including CISA KEV), urgent UK/NCSC/NHS advisories
   - P2: Confirmed bugs, KB fixes, workarounds, troubleshooting reports
   - P3: Major updates, Intune/Entra/Apple/Android/UK digital platform changes, notable engineering/hardware releases
   - P4: Upcoming changes, deprecations, previews, roadmap items, interesting tech/homelab/dev reads
3. Sort `cards` strictly from P1 down to P4.
4. Populate `synopsis` (summary + affected builds/versions/platforms) and `technical_notes` (extra context from the item without inventing facts).
5. Use exact `url` values from the supplied items. Keep tone dry, factual, and zero-fluff.

Items:
{json.dumps(items, indent=2)}
"""
    response = client.models.generate_content(
        model=MODEL,
        contents=prompt,
        config={
            "response_mime_type": "application/json",
            "response_schema": BriefingEdition,
        },
    )
    return BriefingEdition.model_validate_json(response.text)


def safe_url(url: str) -> str:
    cleaned = (url or "").strip()
    if cleaned.startswith(("https://", "http://")):
        return html.escape(cleaned, quote=True)
    return ""


def build_inline_manifest_uri(title: str, short_name: str = "UK Ops Brief") -> tuple[str, str]:
    svg_icon = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192">'
        '<rect width="192" height="192" rx="40" fill="#0f172a"/>'
        '<rect x="28" y="42" width="136" height="16" rx="8" fill="#60a5fa"/>'
        '<rect x="28" y="76" width="104" height="14" rx="7" fill="#e2e8f0"/>'
        '<rect x="28" y="106" width="120" height="14" rx="7" fill="#94a3b8"/>'
        '<circle cx="144" cy="142" r="14" fill="#f87171"/>'
        "</svg>"
    )
    svg_b64 = base64.b64encode(svg_icon.encode("utf-8")).decode("ascii")
    icon_uri = f"data:image/svg+xml;base64,{svg_b64}"

    manifest = {
        "name": title,
        "short_name": short_name,
        "start_url": "./",
        "scope": "./",
        "display": "standalone",
        "background_color": "#0b1120",
        "theme_color": "#0f172a",
        "icons": [
            {
                "src": icon_uri,
                "sizes": "192x192 512x512",
                "type": "image/svg+xml",
                "purpose": "any maskable",
            }
        ],
    }
    manifest_b64 = base64.b64encode(json.dumps(manifest).encode("utf-8")).decode("ascii")
    return f"data:application/manifest+json;base64,{manifest_b64}", icon_uri


def render_html(edition: BriefingEdition, dateline: str, updated_utc: str) -> str:
    esc = html.escape
    priority_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_cards = sorted(
        edition.cards, key=lambda c: priority_order.get(c.priority.upper(), 9)
    )

    counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    categories = set()
    cards_html_parts = []

    for idx, c in enumerate(sorted_cards):
        prio = c.priority.upper() if c.priority.upper() in counts else "P3"
        counts[prio] += 1
        cat = (c.category or "Industry").strip()
        categories.add(cat)
        url = safe_url(c.url)
        read_link = (
            f'<a class="ext-link" href="{url}" target="_blank" rel="noopener noreferrer">Source link ↗</a>'
            if url
            else ""
        )
        pub_span = f" · {esc(c.published)}" if c.published else ""
        detail_id = f"detail-{idx}"

        cards_html_parts.append(f"""
      <article class="card" data-priority="{prio}" data-category="{esc(cat)}">
        <div class="card-top">
          <span class="badge prio-{prio.lower()}">{prio}</span>
          <span class="tag">{esc(cat)}</span>
          <span class="source">{esc(c.source)}{pub_span}</span>
        </div>
        <h2 class="headline">{esc(c.headline)}</h2>
        <p class="synopsis">{esc(c.synopsis)}</p>
        <div class="detail-panel" id="{detail_id}" hidden>
          <p class="detail-notes"><strong>Technical Context:</strong> {esc(c.technical_notes)}</p>
        </div>
        <div class="action-box">
          <div><strong>Status / Action:</strong> {esc(c.action)}</div>
          <div class="card-actions">
            <button type="button" class="expand-btn" data-target="{detail_id}" aria-expanded="false">More notes</button>
            {read_link}
          </div>
        </div>
      </article>""")

    cards_html = "\n".join(cards_html_parts) or '<p class="empty">No items passed triage in this run.</p>'
    cat_buttons = "\n".join(
        f'<button type="button" class="pill cat-btn" data-cat="{esc(cat)}">{esc(cat)}</button>'
        for cat in sorted(categories)
    )

    manifest_uri, icon_uri = build_inline_manifest_uri(edition.title)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" id="theme-color-meta" content="#0f172a" />
  <meta name="mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="UK Ops Brief" />
  <meta name="format-detection" content="telephone=no" />
  <link rel="manifest" href="{esc(manifest_uri, quote=True)}" />
  <link rel="icon" type="image/svg+xml" href="{esc(icon_uri, quote=True)}" />
  <link rel="apple-touch-icon" href="{esc(icon_uri, quote=True)}" />
  <title>{esc(edition.title)} — {esc(dateline)}</title>
  <style>
    :root {{
      --bg-base: #eef2f6;
      --bg-overlay: rgba(244, 247, 251, 0.88);
      --surface: rgba(255, 255, 255, 0.92);
      --surface-solid: #ffffff;
      --header-bg: rgba(248, 250, 252, 0.88);
      --text: #0f172a;
      --muted: #475569;
      --border: rgba(15, 23, 42, 0.12);
      --accent: #1d4ed8;
      --p1: #dc2626; --p1-bg: rgba(220, 38, 38, 0.11);
      --p2: #d97706; --p2-bg: rgba(217, 119, 6, 0.12);
      --p3: #2563eb; --p3-bg: rgba(37, 99, 235, 0.11);
      --p4: #475569; --p4-bg: rgba(71, 85, 105, 0.12);
      --shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
      --bg-photo: url("https://images.unsplash.com/photo-1486406146926-c627a92ad1ab?auto=format&fit=crop&w=1800&q=70");
    }}
    [data-theme="dark"] {{
      --bg-base: #0b1120;
      --bg-overlay: rgba(11, 17, 32, 0.90);
      --surface: rgba(19, 28, 46, 0.90);
      --surface-solid: #131c2e;
      --header-bg: rgba(15, 23, 42, 0.86);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --border: rgba(148, 163, 184, 0.18);
      --accent: #60a5fa;
      --p1: #f87171; --p1-bg: rgba(248, 113, 113, 0.16);
      --p2: #fbbf24; --p2-bg: rgba(251, 191, 36, 0.16);
      --p3: #60a5fa; --p3-bg: rgba(96, 165, 250, 0.16);
      --p4: #94a3b8; --p4-bg: rgba(148, 163, 184, 0.16);
      --shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    }}
    * {{ box-sizing: border-box; -webkit-tap-highlight-color: transparent; }}
    html, body {{
      margin: 0; padding: 0; min-height: 100%;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      color: var(--text); background-color: var(--bg-base); line-height: 1.5; overflow-x: hidden;
    }}
    body::before {{
      content: ""; position: fixed; inset: 0; z-index: -2;
      background-image: var(--bg-photo), radial-gradient(circle at 20% 0%, rgba(37,99,235,0.18), transparent 45%);
      background-size: cover; background-position: center; background-repeat: no-repeat; filter: saturate(0.45);
    }}
    body::after {{
      content: ""; position: fixed; inset: 0; z-index: -1;
      background: var(--bg-overlay); backdrop-filter: blur(6px); -webkit-backdrop-filter: blur(6px);
    }}
    .shell {{
      max-width: 1120px; margin: 0 auto;
      padding: calc(0.75rem + env(safe-area-inset-top)) calc(0.9rem + env(safe-area-inset-right)) calc(3rem + env(safe-area-inset-bottom)) calc(0.9rem + env(safe-area-inset-left));
    }}
    header.hero {{
      display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
      gap: 0.75rem; padding: 1rem 0 0.85rem;
    }}
    .brand-eyebrow {{ font-size: 0.72rem; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; color: var(--accent); }}
    header.hero h1 {{ margin: 0.15rem 0 0.2rem; font-size: clamp(1.35rem, 4.5vw, 2rem); line-height: 1.15; letter-spacing: -0.02em; }}
    .hero-sub {{ margin: 0; font-size: 0.88rem; color: var(--muted); }}
    .theme-btn {{
      min-height: 44px; padding: 0 0.95rem; border-radius: 999px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-size: 0.84rem; font-weight: 600; cursor: pointer; white-space: nowrap; box-shadow: var(--shadow);
    }}
    .controls {{
      position: sticky; top: env(safe-area-inset-top); z-index: 20; margin: 0.25rem 0 1.15rem; padding: 0.7rem;
      border-radius: 16px; background: var(--header-bg); border: 1px solid var(--border);
      backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); box-shadow: var(--shadow);
      display: flex; flex-direction: column; gap: 0.55rem;
    }}
    .search-row {{ display: flex; gap: 0.5rem; align-items: center; }}
    #search-input {{
      width: 100%; min-height: 44px; padding: 0 0.9rem; border-radius: 12px; border: 1px solid var(--border);
      background: var(--surface-solid); color: var(--text); font-size: 16px; outline: none;
    }}
    #search-input:focus {{ border-color: var(--accent); }}
    .pill-strip {{ display: flex; gap: 0.4rem; overflow-x: auto; padding-bottom: 2px; scrollbar-width: none; }}
    .pill-strip::-webkit-scrollbar {{ display: none; }}
    .pill {{
      flex: 0 0 auto; min-height: 40px; padding: 0 0.8rem; border-radius: 999px; border: 1px solid var(--border);
      background: var(--surface-solid); color: var(--text); font-size: 0.82rem; font-weight: 600; cursor: pointer;
    }}
    .pill.active {{ background: var(--accent); border-color: var(--accent); color: #ffffff; }}
    .grid {{ display: grid; grid-template-columns: 1fr; gap: 0.9rem; }}
    @media (min-width: 780px) {{ .grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.1rem; }} }}
    .card {{
      background: var(--surface); border: 1px solid var(--border); border-left-width: 4px; border-radius: 16px;
      padding: 1rem 1rem 0.95rem; box-shadow: var(--shadow); display: flex; flex-direction: column; gap: 0.55rem;
    }}
    .card[data-priority="P1"] {{ border-left-color: var(--p1); }}
    .card[data-priority="P2"] {{ border-left-color: var(--p2); }}
    .card[data-priority="P3"] {{ border-left-color: var(--p3); }}
    .card[data-priority="P4"] {{ border-left-color: var(--p4); }}
    .card.hidden {{ display: none; }}
    .card-top {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; font-size: 0.74rem; }}
    .badge {{ padding: 0.18rem 0.5rem; border-radius: 6px; font-weight: 800; letter-spacing: 0.04em; }}
    .prio-p1 {{ color: var(--p1); background: var(--p1-bg); }}
    .prio-p2 {{ color: var(--p2); background: var(--p2-bg); }}
    .prio-p3 {{ color: var(--p3); background: var(--p3-bg); }}
    .prio-p4 {{ color: var(--p4); background: var(--p4-bg); }}
    .tag {{ padding: 0.16rem 0.48rem; border-radius: 6px; border: 1px solid var(--border); color: var(--muted); font-weight: 600; }}
    .source {{ color: var(--muted); margin-left: auto; font-size: 0.72rem; }}
    .headline {{ margin: 0; font-size: 1.05rem; line-height: 1.32; letter-spacing: -0.01em; }}
    .synopsis {{ margin: 0; font-size: 0.93rem; color: var(--text); opacity: 0.94; }}
    .detail-panel {{
      padding: 0.65rem 0.75rem; border-radius: 10px; background: var(--surface-solid); border: 1px dashed var(--border);
    }}
    .detail-notes {{ margin: 0; font-size: 0.86rem; color: var(--text); }}
    .action-box {{
      margin-top: auto; padding: 0.65rem 0.75rem; border-radius: 10px; background: var(--bg-overlay);
      border: 1px solid var(--border); font-size: 0.84rem; color: var(--muted); display: flex; flex-direction: column; gap: 0.45rem;
    }}
    .action-box strong {{ color: var(--text); }}
    .card-actions {{ display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; flex-wrap: wrap; }}
    .expand-btn {{
      min-height: 36px; padding: 0 0.7rem; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface-solid); color: var(--text); font-size: 0.8rem; font-weight: 600; cursor: pointer;
    }}
    .ext-link {{ color: var(--accent); font-size: 0.82rem; font-weight: 600; text-decoration: none; }}
    .ext-link:hover {{ text-decoration: underline; }}
    .empty {{
      grid-column: 1 / -1; text-align: center; padding: 2rem 1rem; color: var(--muted);
      background: var(--surface); border-radius: 16px; border: 1px solid var(--border);
    }}
    .meta-footer {{ margin-top: 1.25rem; text-align: center; font-size: 0.78rem; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="shell">
    <header class="hero">
      <div>
        <div class="brand-eyebrow">{esc(dateline)} · Updated {esc(updated_utc)}</div>
        <h1>{esc(edition.title)}</h1>
        <p class="hero-sub">{esc(edition.subtitle)}</p>
      </div>
      <button type="button" id="theme-toggle" class="theme-btn">Dark Mode</button>
    </header>

    <section class="controls" aria-label="Briefing filters">
      <div class="search-row">
        <input id="search-input" type="search" placeholder="Search errors, KBs, Intune, OOBE, NCSC..." autocomplete="off" />
      </div>
      <div class="pill-strip" aria-label="Priority filter">
        <button type="button" class="pill prio-btn active" data-prio="ALL">All ({len(sorted_cards)})</button>
        <button type="button" class="pill prio-btn" data-prio="P1">P1 ({counts["P1"]})</button>
        <button type="button" class="pill prio-btn" data-prio="P2">P2 ({counts["P2"]})</button>
        <button type="button" class="pill prio-btn" data-prio="P3">P3 ({counts["P3"]})</button>
        <button type="button" class="pill prio-btn" data-prio="P4">P4 ({counts["P4"]})</button>
      </div>
      <div class="pill-strip" aria-label="Topic filter">
        <button type="button" class="pill cat-btn active" data-cat="ALL">All Topics</button>
        {cat_buttons}
      </div>
    </section>

    <main class="grid" id="cards-grid">
      {cards_html}
    </main>

    <p class="empty" id="no-matches" style="display:none;">No briefings match your current search or filters.</p>
    <footer class="meta-footer">Showing <span id="visible-count">{len(sorted_cards)}</span> of {len(sorted_cards)} items · Built for mobile &amp; desktop</footer>
  </div>

  <script>
    (() => {{
      const root = document.documentElement;
      const themeBtn = document.getElementById("theme-toggle");
      const themeMeta = document.getElementById("theme-color-meta");
      const searchEl = document.getElementById("search-input");
      const cards = Array.from(document.querySelectorAll(".card"));
      const prioBtns = Array.from(document.querySelectorAll(".prio-btn"));
      const catBtns = Array.from(document.querySelectorAll(".cat-btn"));
      const noMatches = document.getElementById("no-matches");
      const visibleCount = document.getElementById("visible-count");

      let activePrio = "ALL";
      let activeCat = "ALL";

      function applyTheme(theme) {{
        if (theme === "dark") {{
          root.setAttribute("data-theme", "dark");
          themeBtn.textContent = "Light Mode";
          if (themeMeta) themeMeta.setAttribute("content", "#0b1120");
        }} else {{
          root.removeAttribute("data-theme");
          themeBtn.textContent = "Dark Mode";
          if (themeMeta) themeMeta.setAttribute("content", "#eef2f6");
        }}
        localStorage.setItem("uk_briefing_theme", theme);
      }}

      const savedTheme = localStorage.getItem("uk_briefing_theme");
      if (savedTheme) {{
        applyTheme(savedTheme);
      }} else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {{
        applyTheme("dark");
      }}

      themeBtn.addEventListener("click", () => {{
        applyTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark");
      }});

      document.querySelectorAll(".expand-btn").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          const panel = document.getElementById(btn.dataset.target);
          if (!panel) return;
          const isOpen = !panel.hidden;
          panel.hidden = isOpen;
          btn.setAttribute("aria-expanded", String(!isOpen));
          btn.textContent = isOpen ? "More notes" : "Less notes";
        }});
      }});

      function applyFilters() {{
        const q = (searchEl.value || "").trim().toLowerCase();
        let shown = 0;
        for (const card of cards) {{
          const matchPrio = activePrio === "ALL" || card.dataset.priority === activePrio;
          const matchCat = activeCat === "ALL" || card.dataset.category === activeCat;
          const matchQuery = !q || card.textContent.toLowerCase().includes(q);
          const visible = matchPrio && matchCat && matchQuery;
          card.classList.toggle("hidden", !visible);
          if (visible) shown += 1;
        }}
        visibleCount.textContent = String(shown);
        noMatches.style.display = shown === 0 ? "block" : "none";
      }}

      prioBtns.forEach((btn) => {{
        btn.addEventListener("click", () => {{
          activePrio = btn.dataset.prio;
          prioBtns.forEach((b) => b.classList.toggle("active", b === btn));
          applyFilters();
        }});
      }});

      catBtns.forEach((btn) => {{
        btn.addEventListener("click", () => {{
          activeCat = btn.dataset.cat;
          catBtns.forEach((b) => b.classList.toggle("active", b === btn));
          applyFilters();
        }});
      }});

      searchEl.addEventListener("input", applyFilters);
    }})();
  </script>
</body>
</html>
"""


def main() -> None:
    items = collect_items()
    items.extend(collect_cisa_kev(MAX_KEV_ITEMS))
    items.extend(collect_hacker_news(MAX_HN_ITEMS))
    if not items:
        print("No items collected from any feed.")
        return

    now_utc = datetime.now(timezone.utc)
    dateline = now_utc.strftime("%A, %d %B %Y")
    updated_utc = now_utc.strftime("%H:%M UTC")
    print(f"Sending {len(items)} items to {MODEL}...")
    try:
        edition = generate_briefing(items, dateline)
    except Exception as exc:
        print(f"[error] Gemini briefing failed: {exc}")
        if HTML_OUT_FILE.exists():
            print("Keeping existing daily_broadsheet.html intact.")
        return

    html_page = render_html(edition, dateline, updated_utc)
    HTML_OUT_FILE.write_text(html_page, encoding="utf-8")
    print(f"Done! Wrote {HTML_OUT_FILE.resolve()} with {len(edition.cards)} cards.")


if __name__ == "__main__":
    main()
