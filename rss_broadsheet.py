import base64
import html
from html.parser import HTMLParser
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import feedparser
from google import genai
from pydantic import BaseModel, Field

FEEDS_TXT_FILE = Path("feeds.txt")
GITHUB_FEEDS_EDIT_URL = os.getenv("GITHUB_FEEDS_EDIT_URL", "").strip()

FALLBACK_FEEDS = [
    "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "https://digital.nhs.uk/feed/cyber-alerts-feed.xml",
    "https://gds.blog.gov.uk/feed/",
    "https://technology.blog.gov.uk/feed/",
    "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "https://www.bleepingcomputer.com/feed/",
    "https://www.bleepingcomputer.com/forum45.xml",
    "https://api.msrc.microsoft.com/update-guide/rss",
    "https://www.microsoft.com/en-us/security/blog/feed/",
    "https://krebsonsecurity.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://www.debian.org/security/dsa",
    "https://cybersecuritynews.com/feed/",
    "https://aws.amazon.com/blogs/security/feed/",
    "https://blog.cloudflare.com/rss/",
    "https://kubernetes.io/feed.xml",
    "https://www.phoronix.com/rss.php",
    "https://status.cloud.microsoft/api/feed/mac",
    "https://www.microsoft.com/releasecommunications/api/v2/m365/rss/",
    "https://www.microsoft.com/releasecommunications/api/v2/azure/rss",
    "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=Microsoft-Security-Baselines",
    "https://www.windowslatest.com/feed/",
    "https://patchmypc.com/blog/feed/",
    "https://call4cloud.nl/feed/",
    "https://oofhours.com/feed/",
    "https://petervanderwoude.nl/feed/",
    "https://deploymentresearch.com/feed/",
    "https://garytown.com/feed/",
    "https://adamtheautomator.com/feed/",
    "https://4sysops.com/feed/",
    "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=microsoft-entra-blog",
    "https://entra.news/feed",
    "https://learn.microsoft.com/api/search/rss?search=%22Windows%2011%22%20%22known%20issues%22&locale=en-us",
    "https://learn.microsoft.com/api/search/rss?search=%22Microsoft%20Intune%22%20%22what%27s%20new%22&locale=en-us",
    "https://learn.microsoft.com/api/search/rss?search=%22Windows%20365%22&locale=en-us",
    "https://www.apple.com/newsroom/rss-feed.rss",
    "https://www.jamf.com/blog/rss/",
    "https://developer.jamf.com/jamf-pro/changelog.rss",
    "https://developer.android.com/blog/atom.xml",
    "https://developer.android.com/feeds/androidx-release-notes.xml",
    "https://www.theregister.com/headlines.atom",
    "https://feeds.arstechnica.com/arstechnica/index?format=xml",
    "https://www.infoworld.com/feed/",
    "https://www.computerworld.com/feed/",
    "https://www.siliconrepublic.com/feed",
    "https://www.osnews.com/files/recent.xml",
    "https://stackoverflow.blog/feed/atom/",
    "https://rss.slashdot.org/Slashdot/slashdot",
    "https://feeds.feedburner.com/PowershellMagazine",
    "https://www.tomshardware.com/feeds/all",
    "https://videocardz.com/rss-feed",
    "https://www.techpowerup.com/rss/news",
    "https://feeds.feedburner.com/ServeTheHome",
    "https://www.semiaccurate.com/feed/",
    "https://www.eetimes.com/feed/",
    "https://semiwiki.com/feed/",
    "https://wccftech.com/feed/",
]

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HN_TOP_STORIES_URL = "https://hacker-news.firebaseio.com/v0/topstories.json"
HN_ITEM_URL_TEMPLATE = "https://hacker-news.firebaseio.com/v0/item/{item_id}.json"

HTML_OUT_FILE = Path("daily_broadsheet.html")
ARTICLES_OUT_DIR = Path("articles")
MAX_ITEMS_PER_FEED = 3
MAX_TOTAL_ITEMS = 240
MAX_KEV_ITEMS = 6
MAX_HN_ITEMS = 6
MAX_SCRAPED_ARTICLES = 80
GEMINI_BATCH_SIZE = 28
GEMINI_BATCH_PAUSE_SEC = 18
MODEL = "gemini-3.5-flash-lite"
RETRY_DELAYS_SEC = (30, 60, 90, 120, 150, 180, 180, 240, 240, 300, 300, 300)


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


class ArticleExtractorParser(HTMLParser):
    """Lightweight stdlib HTML cleaner that extracts readable blocks while skipping nav/chrome."""

    SKIP_TAGS = {
        "script", "style", "noscript", "svg", "nav", "footer", "header",
        "aside", "form", "button", "iframe",
    }
    BLOCK_TAGS = {"p", "h1", "h2", "h3", "h4", "li", "blockquote", "pre"}

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._current_tag: str | None = None
        self._buf: list[str] = []
        self.blocks: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth == 0 and t in self.BLOCK_TAGS:
            self._current_tag = t
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth == 0 and self._current_tag == t:
            text = re.sub(r"\s+", " ", "".join(self._buf)).strip()
            if len(text) >= 35:
                self.blocks.append((t, text))
            self._current_tag = None
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and self._current_tag is not None:
            self._buf.append(data)


def load_feeds_txt(path: Path = FEEDS_TXT_FILE) -> tuple[list[str], str]:
    if not path.exists():
        raw = "\n".join(FALLBACK_FEEDS) + "\n"
        return list(FALLBACK_FEEDS), raw

    raw = path.read_text(encoding="utf-8")
    urls: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("https://", "http://")) and stripped not in seen:
            seen.add(stripped)
            urls.append(stripped)
    return (urls or list(FALLBACK_FEEDS)), raw


def fetch_url_text(url: str, timeout: int = 15) -> str:
    req = Request(
        url,
        headers={
            "User-Agent": "UKAdminBriefing/2.9 (endpoint-ops-digest; +https://github.com)",
            "Accept": "text/html, application/rss+xml, application/atom+xml, application/xml, application/json, text/xml, */*",
        },
    )
    with urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def collect_items(feeds: list[str]) -> list[dict]:
    per_feed_buckets: list[list[dict]] = []
    for url in feeds:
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
        bucket = []
        for entry in entries[:MAX_ITEMS_PER_FEED]:
            bucket.append({
                "source": source_title,
                "title": (entry.get("title") or "Untitled").strip(),
                "link": (entry.get("link") or "").strip(),
                "published": (entry.get("published") or entry.get("updated") or "").strip(),
                "summary": (entry.get("summary") or entry.get("description") or "").strip()[:550],
            })
        per_feed_buckets.append(bucket)

    # Round-robin across feeds so lower-section sources still get sampled before MAX_TOTAL_ITEMS
    items: list[dict] = []
    for depth in range(MAX_ITEMS_PER_FEED):
        for bucket in per_feed_buckets:
            if len(items) >= MAX_TOTAL_ITEMS:
                break
            if depth < len(bucket):
                items.append(bucket[depth])
        if len(items) >= MAX_TOTAL_ITEMS:
            break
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
                link = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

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


def _generate_batch(client: genai.Client, batch: list[dict], dateline: str) -> list[BriefingCard]:
    prompt = f"""You are a senior UK enterprise & public-sector endpoint-management engineer.
Date: {dateline}

Convert the RSS and JSON feed items below into BriefingCard objects.
Rules:
1. Keep ALL distinct, non-duplicate technical items, outages, CVEs, KBs, MDM/Entra/Apple/Android updates, and hardware stories in this batch. Do NOT over-prune to a tiny summary.
2. Merge exact duplicates only.
3. Assign `priority`:
   - P1: Active service outages, broken Windows updates, OOBE/Autopilot blockers, actively exploited vulnerabilities (including CISA KEV), urgent UK/NCSC/NHS advisories
   - P2: Confirmed bugs, KB fixes, workarounds, troubleshooting reports
   - P3: Major updates, Intune/Entra/Apple/Android/UK digital platform changes, notable engineering/hardware releases
   - P4: Upcoming changes, deprecations, previews, roadmap items, interesting tech/homelab/dev reads
4. Populate `synopsis`, `technical_notes`, and `action` using exact `url` values from the input items. Keep tone dry, factual, and zero-fluff.

Items:
{json.dumps(batch, indent=2)}
"""
    last_exc: Exception | None = None
    total_tries = len(RETRY_DELAYS_SEC) + 1

    for attempt in range(1, total_tries + 1):
        try:
            response = client.models.generate_content(
                model=MODEL,
                contents=prompt,
                config={
                    "response_mime_type": "application/json",
                    "response_schema": BriefingEdition,
                },
            )
            edition = BriefingEdition.model_validate_json(response.text)
            return edition.cards
        except Exception as exc:
            last_exc = exc
            msg = str(exc)
            retryable = any(
                token in msg
                for token in (
                    "503", "429", "500", "504",
                    "UNAVAILABLE", "RESOURCE_EXHAUSTED", "overloaded",
                )
            )
            if not retryable or attempt == total_tries:
                break
            sleep_for = RETRY_DELAYS_SEC[attempt - 1]
            print(f"[stall] attempt {attempt}/{total_tries} busy — waiting {sleep_for}s...")
            time.sleep(sleep_for)

    assert last_exc is not None
    raise last_exc


def generate_briefing(items: list[dict], dateline: str) -> BriefingEdition:
    client = genai.Client()
    all_cards: list[BriefingCard] = []
    seen_keys: set[str] = set()

    total_batches = (len(items) + GEMINI_BATCH_SIZE - 1) // GEMINI_BATCH_SIZE
    for i in range(0, len(items), GEMINI_BATCH_SIZE):
        batch = items[i : i + GEMINI_BATCH_SIZE]
        batch_num = (i // GEMINI_BATCH_SIZE) + 1
        print(f"[batch {batch_num}/{total_batches}] Sending {len(batch)} items to {MODEL}...")
        cards = _generate_batch(client, batch, dateline)
        for card in cards:
            key = (card.url or card.headline).strip().lower()
            if key and key not in seen_keys:
                seen_keys.add(key)
                all_cards.append(card)
        if i + GEMINI_BATCH_SIZE < len(items):
            print(f"[pace] waiting {GEMINI_BATCH_PAUSE_SEC}s before next batch...")
            time.sleep(GEMINI_BATCH_PAUSE_SEC)

    return BriefingEdition(cards=all_cards)


def safe_url(url: str) -> str:
    cleaned = (url or "").strip()
    if cleaned.startswith(("https://", "http://")):
        return html.escape(cleaned, quote=True)
    return ""


def extract_article_blocks(url: str) -> list[tuple[str, str]]:
    if not url.startswith(("https://", "http://")):
        return []
    raw_html = fetch_url_text(url, timeout=10)
    parser = ArticleExtractorParser()
    parser.feed(raw_html)
    seen = set()
    clean_blocks: list[tuple[str, str]] = []
    for tag, text in parser.blocks:
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        clean_blocks.append((tag, text))
        if len(clean_blocks) >= 28:
            break
    return clean_blocks


def build_inline_manifest_uri(
    title: str, short_name: str = "UK Ops Brief", start_url: str = "./"
) -> tuple[str, str]:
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
        "start_url": start_url,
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


def shared_theme_styles(
    manifest_uri: str,
    icon_uri: str,
    page_title: str,
    feeds_txt_raw: str,
    gh_edit_url: str,
) -> str:
    esc = html.escape
    feeds_b64 = base64.b64encode(feeds_txt_raw.encode("utf-8")).decode("ascii")
    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark" data-style="console" data-reading="false">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" id="theme-color-meta" content="#0b0f17" />
  <meta name="mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="UK Ops Brief" />
  <meta name="format-detection" content="telephone=no" />
  <link rel="manifest" href="{esc(manifest_uri, quote=True)}" />
  <link rel="icon" type="image/svg+xml" href="{esc(icon_uri, quote=True)}" />
  <link rel="apple-touch-icon" href="{esc(icon_uri, quote=True)}" />
  <title>{esc(page_title)}</title>
  <style>
    :root {{
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      --font-serif: Georgia, "Times New Roman", "Liberation Serif", serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;

      --bg-base: #f4f6f9;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --header-bg: rgba(248, 250, 252, 0.90);
      --text: #0f172a;
      --muted: #475569;
      --border: rgba(15, 23, 42, 0.14);
      --accent: #1d4ed8;
      --p1: #dc2626; --p1-bg: rgba(220, 38, 38, 0.11);
      --p2: #d97706; --p2-bg: rgba(217, 119, 6, 0.12);
      --p3: #2563eb; --p3-bg: rgba(37, 99, 235, 0.11);
      --p4: #475569; --p4-bg: rgba(71, 85, 105, 0.12);
      --shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
      --grid-color: rgba(15, 23, 42, 0.05);
      --shell-max: 1120px;
      --body-size: 1rem;
      --body-lh: 1.5;
    }}
    [data-theme="dark"] {{
      --bg-base: #0b0f17;
      --surface: #121826;
      --surface-alt: #0f1522;
      --header-bg: rgba(13, 18, 30, 0.88);
      --text: #eef2f7;
      --muted: #94a3b8;
      --border: rgba(148, 163, 184, 0.20);
      --accent: #60a5fa;
      --p1: #f87171; --p1-bg: rgba(248, 113, 113, 0.16);
      --p2: #fbbf24; --p2-bg: rgba(251, 191, 36, 0.16);
      --p3: #60a5fa; --p3-bg: rgba(96, 165, 250, 0.16);
      --p4: #94a3b8; --p4-bg: rgba(148, 163, 184, 0.16);
      --shadow: 0 10px 28px rgba(0, 0, 0, 0.35);
      --grid-color: rgba(148, 163, 184, 0.06);
    }}

    /* Easy Reading Mode (low-glare morning/late-night comfort) */
    html[data-reading="true"] {{
      --shell-max: 760px;
      --body-size: 1.06rem;
      --body-lh: 1.72;
      --bg-base: #efe9dc;
      --surface: #f7f3ea;
      --surface-alt: #eae3d4;
      --header-bg: rgba(239, 233, 220, 0.95);
      --text: #2a2621;
      --muted: #655d53;
      --border: rgba(42, 38, 33, 0.16);
      --accent: #6d597a;
      --shadow: none;
    }}
    html[data-theme="dark"][data-reading="true"],
    html[data-style="matrix"][data-reading="true"] {{
      --bg-base: #15171a;
      --surface: #1c1f24;
      --surface-alt: #181b20;
      --header-bg: rgba(21, 23, 26, 0.95);
      --text: #d6d1c7;
      --muted: #989287;
      --border: rgba(214, 209, 199, 0.15);
      --accent: #a3b18a;
      --shadow: none;
    }}
    html[data-reading="true"] body {{
      background-image: none !important;
      font-family: var(--font-sans) !important;
    }}
    html[data-reading="true"] body::after {{ display: none !important; }}
    html[data-reading="true"] .headline {{
      color: var(--text) !important;
      text-shadow: none !important;
      font-family: var(--font-serif) !important;
    }}
    html[data-reading="true"] .grid {{
      grid-template-columns: 1fr !important;
      gap: 0.85rem !important;
    }}

    /* Style 1: Crisp Ops Console */
    html[data-style="console"] {{
      --body-font: var(--font-sans);
      --head-font: var(--font-mono);
      --meta-font: var(--font-mono);
      --radius-card: 6px;
      --radius-ctrl: 6px;
      --radius-pill: 4px;
      --card-pad: 0.85rem 0.9rem;
      --grid-gap: 0.7rem;
      --blur: 0px;
    }}
    html[data-style="console"] body {{
      background-image:
        linear-gradient(to right, var(--grid-color) 1px, transparent 1px),
        linear-gradient(to bottom, var(--grid-color) 1px, transparent 1px);
      background-size: 28px 28px;
    }}
    html[data-style="console"] header.hero h1 {{
      text-transform: uppercase;
      letter-spacing: 0.02em;
      font-size: clamp(1.15rem, 4vw, 1.55rem);
    }}
    html[data-style="console"] .brand-eyebrow::before {{
      content: "// ";
      opacity: 0.75;
    }}
    html[data-style="console"] .action-box {{
      border-left: 3px solid var(--accent);
      background: var(--surface-alt);
    }}
    html[data-style="console"] .action-text {{
      font-family: var(--font-mono);
      font-size: 0.79rem;
    }}

    /* Style 2: Editorial Broadsheet */
    html[data-style="broadsheet"] {{
      --body-font: var(--font-sans);
      --head-font: var(--font-serif);
      --meta-font: var(--font-sans);
      --radius-card: 0px;
      --radius-ctrl: 2px;
      --radius-pill: 999px;
      --card-pad: 1.05rem 0.25rem;
      --grid-gap: 0px 2rem;
      --shadow: none;
      --blur: 0px;
    }}
    html[data-style="broadsheet"] body {{ background-image: none; }}
    html[data-style="broadsheet"] header.hero {{
      border-top: 3px double var(--border);
      border-bottom: 1px solid var(--border);
      padding: 1rem 0;
      margin-bottom: 0.5rem;
    }}
    html[data-style="broadsheet"] header.hero h1 {{
      font-family: var(--font-serif);
      font-weight: 700;
      letter-spacing: -0.015em;
      font-size: clamp(1.5rem, 5.2vw, 2.2rem);
    }}
    html[data-style="broadsheet"] .controls {{
      border-left: none; border-right: none; border-radius: 0;
      background: var(--bg-base); box-shadow: none; padding: 0.65rem 0;
    }}
    html[data-style="broadsheet"] .card {{
      background: transparent; border: none; border-bottom: 1px solid var(--border);
      border-left: none !important; box-shadow: none; border-radius: 0;
    }}
    html[data-style="broadsheet"] .action-box {{
      background: transparent; border: none; border-top: 1px dotted var(--border);
      padding: 0.55rem 0 0; border-radius: 0;
    }}

    /* Style 3: Modern Tactile Glass */
    html[data-style="glass"] {{
      --body-font: var(--font-sans);
      --head-font: var(--font-sans);
      --meta-font: var(--font-sans);
      --radius-card: 18px;
      --radius-ctrl: 14px;
      --radius-pill: 999px;
      --card-pad: 1.05rem 1.05rem 0.95rem;
      --grid-gap: 1rem;
      --blur: 14px;
    }}
    html[data-style="glass"] body {{
      background-image:
        radial-gradient(circle at 12% 10%, rgba(59, 130, 246, 0.22), transparent 42%),
        radial-gradient(circle at 88% 18%, rgba(16, 185, 129, 0.14), transparent 40%),
        radial-gradient(circle at 50% 90%, rgba(99, 102, 241, 0.14), transparent 45%);
      background-attachment: fixed;
    }}
    html[data-style="glass"] .card,
    html[data-style="glass"] .reader-article {{
      background: rgba(255, 255, 255, 0.72);
      backdrop-filter: blur(var(--blur));
      -webkit-backdrop-filter: blur(var(--blur));
    }}
    html[data-theme="dark"][data-style="glass"] .card,
    html[data-theme="dark"][data-style="glass"] .reader-article {{
      background: rgba(18, 24, 38, 0.72);
    }}
    html[data-style="glass"] .controls {{
      backdrop-filter: blur(var(--blur));
      -webkit-backdrop-filter: blur(var(--blur));
    }}

    /* Style 4: Matrix CRT Terminal */
    html[data-style="matrix"] {{
      --body-font: var(--font-mono);
      --head-font: var(--font-mono);
      --meta-font: var(--font-mono);
      --bg-base: #020804;
      --surface: #041208;
      --surface-alt: #030d06;
      --header-bg: rgba(2, 10, 5, 0.94);
      --text: #b9ffca;
      --muted: #3fb968;
      --border: rgba(0, 255, 65, 0.26);
      --accent: #00ff41;
      --p1: #ff4d4d; --p1-bg: rgba(255, 77, 77, 0.16);
      --p2: #facc15; --p2-bg: rgba(250, 204, 21, 0.14);
      --p3: #00ff41; --p3-bg: rgba(0, 255, 65, 0.14);
      --p4: #3fb968; --p4-bg: rgba(63, 185, 104, 0.14);
      --shadow: 0 0 18px rgba(0, 255, 65, 0.08);
      --radius-card: 2px;
      --radius-ctrl: 2px;
      --radius-pill: 2px;
      --card-pad: 0.85rem 0.9rem;
      --grid-gap: 0.75rem;
      --blur: 0px;
    }}
    html[data-style="matrix"] body {{
      background-image:
        radial-gradient(circle at 50% 0%, rgba(0, 255, 65, 0.10), transparent 55%),
        linear-gradient(to bottom, rgba(0, 255, 65, 0.03) 1px, transparent 1px);
      background-size: 100% 100%, 100% 4px;
    }}
    html[data-style="matrix"] body::after {{
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 999;
      background: repeating-linear-gradient(
        to bottom,
        rgba(0, 0, 0, 0) 0px,
        rgba(0, 0, 0, 0) 2px,
        rgba(0, 0, 0, 0.16) 3px
      );
    }}
    html[data-style="matrix"] header.hero h1,
    html[data-style="matrix"] .headline {{
      color: #00ff41;
      text-shadow: 0 0 8px rgba(0, 255, 65, 0.35);
    }}
    html[data-style="matrix"] header.hero h1 {{
      text-transform: uppercase;
      letter-spacing: 0.04em;
      font-size: clamp(1.15rem, 4vw, 1.55rem);
    }}
    html[data-style="matrix"] .brand-eyebrow::before {{
      content: "SYS:// ";
    }}
    html[data-style="matrix"] .style-btn.active,
    html[data-style="matrix"] .pill.active {{
      background: #00ff41;
      border-color: #00ff41;
      color: #020804;
      box-shadow: 0 0 10px rgba(0, 255, 65, 0.4);
    }}
    html[data-style="matrix"] .action-box {{
      border-left: 3px solid #00ff41;
    }}
    html[data-style="matrix"] .action-text::before {{
      content: "> ";
      color: #00ff41;
    }}

    * {{ box-sizing: border-box; -webkit-tap-highlight-color: transparent; }}
    html, body {{
      margin: 0; padding: 0; min-height: 100%;
      font-family: var(--body-font);
      font-size: var(--body-size);
      color: var(--text);
      background-color: var(--bg-base);
      line-height: var(--body-lh);
      overflow-x: hidden;
    }}
    .shell {{
      max-width: var(--shell-max);
      margin: 0 auto;
      padding: calc(0.75rem + env(safe-area-inset-top)) calc(0.9rem + env(safe-area-inset-right)) calc(3rem + env(safe-area-inset-bottom)) calc(0.9rem + env(safe-area-inset-left));
    }}
    header.hero {{
      display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
      gap: 0.75rem; padding: 0.85rem 0 0.7rem;
    }}
    .brand-eyebrow {{
      font-family: var(--meta-font); font-size: 0.72rem; font-weight: 700;
      letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent);
      cursor: pointer; user-select: none;
    }}
    header.hero h1 {{
      font-family: var(--head-font); margin: 0.15rem 0 0.2rem;
      font-size: clamp(1.35rem, 4.5vw, 1.9rem); line-height: 1.15;
    }}
    .hero-sub {{ margin: 0; font-size: 0.86rem; color: var(--muted); }}
    .header-actions {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }}
    .style-switcher {{
      display: inline-flex; flex-wrap: wrap; border: 1px solid var(--border); border-radius: var(--radius-ctrl);
      background: var(--surface); padding: 2px; gap: 2px;
    }}
    .style-btn {{
      min-height: 36px; padding: 0 0.6rem; border: none; border-radius: calc(var(--radius-ctrl) - 2px);
      background: transparent; color: var(--muted); font-family: var(--meta-font);
      font-size: 0.73rem; font-weight: 700; cursor: pointer;
    }}
    .style-btn.active {{ background: var(--accent); color: #ffffff; }}
    .theme-btn, .back-link {{
      min-height: 40px; padding: 0 0.85rem; border-radius: var(--radius-ctrl);
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-family: var(--meta-font); font-size: 0.76rem; font-weight: 700; cursor: pointer;
      white-space: nowrap; text-decoration: none; display: inline-flex; align-items: center;
    }}
    .theme-btn[aria-pressed="true"] {{ border-color: var(--accent); color: var(--accent); }}
    .controls {{
      position: sticky; top: env(safe-area-inset-top); z-index: 20; margin: 0.25rem 0 1rem; padding: 0.65rem;
      border-radius: var(--radius-card); background: var(--header-bg); border: 1px solid var(--border);
      box-shadow: var(--shadow); display: flex; flex-direction: column; gap: 0.5rem;
    }}
    #search-input {{
      width: 100%; min-height: 42px; padding: 0 0.85rem; border-radius: var(--radius-ctrl);
      border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 16px; outline: none;
    }}
    #search-input:focus {{ border-color: var(--accent); }}
    .pill-strip {{ display: flex; gap: 0.35rem; overflow-x: auto; padding-bottom: 2px; scrollbar-width: none; }}
    .pill-strip::-webkit-scrollbar {{ display: none; }}
    .pill {{
      flex: 0 0 auto; min-height: 36px; padding: 0 0.72rem; border-radius: var(--radius-pill);
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-family: var(--meta-font); font-size: 0.76rem; font-weight: 700; cursor: pointer;
    }}
    .pill.active {{ background: var(--accent); border-color: var(--accent); color: #ffffff; }}
    .grid {{ display: grid; grid-template-columns: 1fr; gap: var(--grid-gap); }}
    @media (min-width: 780px) {{ .grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
    .card {{
      background: var(--surface); border: 1px solid var(--border); border-left-width: 4px;
      border-radius: var(--radius-card); padding: var(--card-pad); box-shadow: var(--shadow);
      display: flex; flex-direction: column; gap: 0.5rem;
    }}
    .card[data-priority="P1"] {{ border-left-color: var(--p1); }}
    .card[data-priority="P2"] {{ border-left-color: var(--p2); }}
    .card[data-priority="P3"] {{ border-left-color: var(--p3); }}
    .card[data-priority="P4"] {{ border-left-color: var(--p4); }}
    .card.hidden {{ display: none; }}
    .card-top {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.35rem; font-family: var(--meta-font); font-size: 0.7rem; }}
    .badge {{ padding: 0.16rem 0.46rem; border-radius: var(--radius-pill); font-weight: 800; letter-spacing: 0.04em; }}
    .prio-p1 {{ color: var(--p1); background: var(--p1-bg); }}
    .prio-p2 {{ color: var(--p2); background: var(--p2-bg); }}
    .prio-p3 {{ color: var(--p3); background: var(--p3-bg); }}
    .prio-p4 {{ color: var(--p4); background: var(--p4-bg); }}
    .tag {{ padding: 0.14rem 0.44rem; border-radius: var(--radius-pill); border: 1px solid var(--border); color: var(--muted); font-weight: 600; }}
    .source {{ color: var(--muted); margin-left: auto; font-size: 0.69rem; }}
    .headline {{ font-family: var(--head-font); margin: 0; font-size: 1.03rem; line-height: 1.3; letter-spacing: -0.01em; }}
    .synopsis {{ margin: 0; font-size: 0.91rem; color: var(--text); opacity: 0.93; }}
    .detail-panel {{
      padding: 0.6rem 0.7rem; border-radius: var(--radius-ctrl); background: var(--surface-alt); border: 1px dashed var(--border);
    }}
    .detail-notes {{ margin: 0; font-size: 0.84rem; color: var(--text); }}
    .action-box {{
      margin-top: auto; padding: 0.6rem 0.7rem; border-radius: var(--radius-ctrl); background: var(--surface-alt);
      border: 1px solid var(--border); font-size: 0.82rem; color: var(--muted); display: flex; flex-direction: column; gap: 0.4rem;
    }}
    .action-box strong {{ color: var(--text); }}
    .card-actions {{ display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; flex-wrap: wrap; }}
    .btn-row {{ display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; }}
    .expand-btn, .reader-btn {{
      min-height: 34px; padding: 0 0.65rem; border-radius: var(--radius-ctrl); border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-family: var(--meta-font);
      font-size: 0.74rem; font-weight: 700; cursor: pointer; text-decoration: none; display: inline-flex; align-items: center;
    }}
    .reader-btn {{ border-color: var(--accent); color: var(--accent); }}
    .ext-link {{ color: var(--muted); font-family: var(--meta-font); font-size: 0.74rem; font-weight: 600; text-decoration: none; }}
    .ext-link:hover {{ color: var(--accent); text-decoration: underline; }}
    .reader-article {{
      max-width: 780px; margin: 0.5rem auto 0; background: var(--surface); border: 1px solid var(--border);
      border-radius: var(--radius-card); padding: 1.15rem 1.1rem; box-shadow: var(--shadow);
      display: flex; flex-direction: column; gap: 0.85rem;
    }}
    .reader-section {{
      padding: 0.8rem 0.85rem; border-radius: var(--radius-ctrl); background: var(--surface-alt); border: 1px solid var(--border);
    }}
    .reader-section h2 {{ font-family: var(--head-font); font-size: 0.95rem; margin: 0 0 0.35rem; }}
    .reader-section p {{ margin: 0; font-size: 0.9rem; }}
    .reader-body h2, .reader-body h3 {{ font-family: var(--head-font); margin: 1.1rem 0 0.35rem; line-height: 1.25; }}
    .reader-body p {{ margin: 0 0 0.85rem; font-size: 0.98rem; line-height: 1.62; }}
    .reader-body blockquote {{
      margin: 0.8rem 0; padding: 0.5rem 0.85rem; border-left: 3px solid var(--accent);
      background: var(--surface-alt); color: var(--muted);
    }}
    .empty {{
      grid-column: 1 / -1; text-align: center; padding: 2rem 1rem; color: var(--muted);
      background: var(--surface); border-radius: var(--radius-card); border: 1px solid var(--border);
    }}
    .meta-footer {{
      margin-top: 1.5rem; text-align: center; font-family: var(--meta-font); font-size: 0.74rem; color: var(--muted);
    }}
    #feed-modal {{
      display: none; position: fixed; inset: 0; z-index: 1000; background: rgba(0,0,0,0.65);
      padding: 1rem; align-items: center; justify-content: center;
    }}
    #feed-modal.open {{ display: flex; }}
    .modal-panel {{
      width: 100%; max-width: 600px; background: var(--surface); color: var(--text);
      border: 1px solid var(--border); border-radius: var(--radius-card); padding: 1rem;
      display: flex; flex-direction: column; gap: 0.6rem; box-shadow: var(--shadow);
    }}
  </style>
</head>
  <script id="repo-feeds-b64" type="application/json">"{esc(feeds_b64)}"</script>
  <div id="feed-modal" role="dialog" aria-modal="true" aria-label="Hidden Feed Lab">
    <div class="modal-panel">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong style="font-family:var(--meta-font);font-size:0.84rem;">HIDDEN FEED LAB (TEST LOCAL + EXPORT feeds.txt)</strong>
        <button type="button" id="feed-close" class="theme-btn">Close</button>
      </div>
      <div style="display:flex;gap:0.4rem;flex-wrap:wrap;">
        <input id="feed-test-url" type="url" placeholder="https://example.com/feed.xml" style="flex:1;min-width:220px;min-height:38px;padding:0 0.65rem;border-radius:var(--radius-ctrl);border:1px solid var(--border);background:var(--surface-alt);color:var(--text);" />
        <button type="button" id="feed-test-btn" class="expand-btn">Test Feed</button>
        <button type="button" id="feed-add-btn" class="reader-btn">Add Local</button>
      </div>
      <div id="feed-test-status" style="font-family:var(--meta-font);font-size:0.75rem;color:var(--muted);">Triple-click eyebrow or press Ctrl+Alt+F.</div>
      <textarea id="feed-txt-out" rows="9" style="width:100%;font-family:var(--font-mono);font-size:0.75rem;padding:0.55rem;border-radius:var(--radius-ctrl);border:1px solid var(--border);background:var(--surface-alt);color:var(--text);"></textarea>
      <div style="display:flex;gap:0.45rem;flex-wrap:wrap;">
        <button type="button" id="feed-copy-btn" class="expand-btn">Copy feeds.txt</button>
        <button type="button" id="feed-dl-btn" class="expand-btn">Download feeds.txt</button>
        <button type="button" id="feed-clear-btn" class="expand-btn">Clear Local Tests</button>
        <a id="feed-gh-link" class="reader-btn" href="{esc(gh_edit_url, quote=True)}" target="_blank" rel="noopener" style="{'' if gh_edit_url else 'display:none;'}">Edit feeds.txt on GitHub</a>
      </div>
    </div>
  </div>"""


def shared_switcher_script() -> str:
    return """  <script>
    (() => {
      const root = document.documentElement;
      const themeBtn = document.getElementById("theme-toggle");
      const readingBtn = document.getElementById("reading-toggle");
      const themeMeta = document.getElementById("theme-color-meta");
      const styleBtns = Array.from(document.querySelectorAll(".style-btn"));

      function syncThemeMeta() {
        if (!themeMeta) return;
        if (root.getAttribute("data-reading") === "true") {
          themeMeta.setAttribute("content", root.getAttribute("data-theme") === "dark" ? "#15171a" : "#efe9dc");
        } else if (root.getAttribute("data-style") === "matrix") {
          themeMeta.setAttribute("content", "#020804");
        } else if (root.getAttribute("data-theme") === "dark") {
          themeMeta.setAttribute("content", "#0b0f17");
        } else {
          themeMeta.setAttribute("content", "#f4f6f9");
        }
      }

      function applyStyle(style) {
        const valid = ["console", "broadsheet", "glass", "matrix"];
        const chosen = valid.includes(style) ? style : "console";
        root.setAttribute("data-style", chosen);
        styleBtns.forEach((b) => b.classList.toggle("active", b.dataset.style === chosen));
        localStorage.setItem("uk_briefing_style", chosen);
        syncThemeMeta();
      }

      function applyTheme(theme) {
        if (theme === "dark") {
          root.setAttribute("data-theme", "dark");
          if (themeBtn) themeBtn.textContent = "Light";
        } else {
          root.removeAttribute("data-theme");
          if (themeBtn) themeBtn.textContent = "Dark";
        }
        localStorage.setItem("uk_briefing_theme", theme);
        syncThemeMeta();
      }

      function applyReading(enabled) {
        root.setAttribute("data-reading", enabled ? "true" : "false");
        if (readingBtn) readingBtn.setAttribute("aria-pressed", enabled ? "true" : "false");
        localStorage.setItem("uk_briefing_reading", enabled ? "true" : "false");
        syncThemeMeta();
      }

      applyStyle(localStorage.getItem("uk_briefing_style") || "console");
      applyTheme(localStorage.getItem("uk_briefing_theme") || "dark");
      applyReading(localStorage.getItem("uk_briefing_reading") === "true");

      styleBtns.forEach((btn) => {
        btn.addEventListener("click", () => applyStyle(btn.dataset.style));
      });

      if (themeBtn) {
        themeBtn.addEventListener("click", () => {
          applyTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark");
        });
      }

      if (readingBtn) {
        readingBtn.addEventListener("click", () => {
          applyReading(root.getAttribute("data-reading") !== "true");
        });
      }

      const STORAGE_KEY = "uk_briefing_local_feeds_v1";
      const modal = document.getElementById("feed-modal");
      const eyebrow = document.querySelector(".brand-eyebrow");
      const out = document.getElementById("feed-txt-out");
      const status = document.getElementById("feed-test-status");
      const urlInput = document.getElementById("feed-test-url");
      const b64El = document.getElementById("repo-feeds-b64");

      const decodeRepoFeeds = () => {
        try {
          const rawB64 = JSON.parse(b64El?.textContent || '""');
          const bytes = Uint8Array.from(atob(rawB64), (c) => c.charCodeAt(0));
          return new TextDecoder().decode(bytes);
        } catch {
          return "";
        }
      };
      const getLocalFeeds = () => {
        try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]"); } catch { return []; }
      };
      const setLocalFeeds = (arr) => localStorage.setItem(STORAGE_KEY, JSON.stringify(arr));

      const refreshTextarea = () => {
        if (!out) return;
        const base = decodeRepoFeeds().trimEnd();
        const locals = getLocalFeeds();
        out.value = locals.length
          ? `${base}\\n\\n# --- Local Tested Feeds (pending commit to feeds.txt) ---\\n${locals.join("\\n")}\\n`
          : `${base}\\n`;
      };

      const openModal = () => { refreshTextarea(); modal?.classList.add("open"); };
      const closeModal = () => modal?.classList.remove("open");

      let clicks = 0, timer = null;
      eyebrow?.addEventListener("click", () => {
        clicks += 1;
        clearTimeout(timer);
        timer = setTimeout(() => { clicks = 0; }, 700);
        if (clicks >= 3) { clicks = 0; openModal(); }
      });
      document.addEventListener("keydown", (e) => {
        if (e.ctrlKey && e.altKey && e.key.toLowerCase() === "f") {
          e.preventDefault();
          modal?.classList.contains("open") ? closeModal() : openModal();
        }
      });
      document.getElementById("feed-close")?.addEventListener("click", closeModal);
      modal?.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });

      document.getElementById("feed-test-btn")?.addEventListener("click", async () => {
        const u = (urlInput?.value || "").trim();
        if (!/^https?:\\/\\//i.test(u)) {
          if (status) status.textContent = "Enter a valid http(s) URL.";
          return;
        }
        if (status) status.textContent = "Testing feed...";
        try {
          const res = await fetch(u);
          const txt = await res.text();
          const doc = new DOMParser().parseFromString(txt, "text/xml");
          const count = doc.querySelectorAll("item, entry").length;
          if (status) status.textContent = `OK (${res.status}) — parsed ${count} items.`;
        } catch (err) {
          if (status) status.textContent = `Browser fetch blocked/CORS (${err.message}). Still safe to add for feeds.txt export.`;
        }
      });

      document.getElementById("feed-add-btn")?.addEventListener("click", () => {
        const u = (urlInput?.value || "").trim();
        if (!/^https?:\\/\\//i.test(u)) return;
        const locals = getLocalFeeds();
        if (!locals.includes(u)) { locals.push(u); setLocalFeeds(locals); }
        if (urlInput) urlInput.value = "";
        refreshTextarea();
        if (status) status.textContent = "Added to local list. Copy/download feeds.txt when ready to commit.";
      });

      document.getElementById("feed-clear-btn")?.addEventListener("click", () => {
        setLocalFeeds([]);
        refreshTextarea();
        if (status) status.textContent = "Cleared local test feeds.";
      });
      document.getElementById("feed-copy-btn")?.addEventListener("click", () => navigator.clipboard?.writeText(out?.value || ""));
      document.getElementById("feed-dl-btn")?.addEventListener("click", () => {
        const blob = new Blob([out?.value || ""], { type: "text/plain;charset=utf-8" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "feeds.txt";
        a.click();
        URL.revokeObjectURL(a.href);
      });
    })();
  </script>"""


def render_article_reader_html(
    card: BriefingCard,
    prio: str,
    cat: str,
    reader_rel_path: str,
    blocks: list[tuple[str, str]],
    dateline: str,
    feeds_txt_raw: str,
) -> str:
    esc = html.escape
    manifest_uri, icon_uri = build_inline_manifest_uri(
        card.headline, short_name="Briefing Note", start_url=f"../{reader_rel_path}"
    )
    head = shared_theme_styles(
        manifest_uri, icon_uri, f"{card.headline} — UK Ops Brief", feeds_txt_raw, GITHUB_FEEDS_EDIT_URL
    )
    url = safe_url(card.url)
    ext_html = (
        f'<a class="ext-link" href="{url}" target="_blank" rel="noopener noreferrer">Original source ↗</a>'
        if url
        else ""
    )

    if blocks:
        body_parts = []
        for tag, text in blocks:
            if tag in ("h1", "h2", "h3", "h4"):
                body_parts.append(f"<h2>{esc(text)}</h2>")
            elif tag == "blockquote":
                body_parts.append(f"<blockquote><p>{esc(text)}</p></blockquote>")
            else:
                body_parts.append(f"<p>{esc(text)}</p>")
        body_html = "\n        ".join(body_parts)
    else:
        body_html = (
            "<p>Full source HTML could not be extracted cleanly (blocked, paywalled, or feed-only). "
            "Use the AI synopsis, technical notes, and status box above—or open the original source link if needed.</p>"
        )

    return f"""{head}
<body>
  <div class="shell">
    <header class="hero">
      <div>
        <div class="brand-eyebrow">{esc(dateline)} · {esc(card.source)}</div>
        <h1>{esc(card.headline)}</h1>
      </div>
      <div class="header-actions">
        <a class="back-link" href="../index.html">← Briefing</a>
        <div class="style-switcher" role="group" aria-label="Layout style">
          <button type="button" class="style-btn" data-style="console">Console</button>
          <button type="button" class="style-btn" data-style="broadsheet">Broadsheet</button>
          <button type="button" class="style-btn" data-style="glass">Glass</button>
          <button type="button" class="style-btn" data-style="matrix">Matrix</button>
        </div>
        <button type="button" id="reading-toggle" class="theme-btn" aria-pressed="false">Reading</button>
        <button type="button" id="theme-toggle" class="theme-btn">Light</button>
      </div>
    </header>

    <article class="reader-article">
      <div class="card-top">
        <span class="badge prio-{prio.lower()}">{prio}</span>
        <span class="tag">{esc(cat)}</span>
        <span class="source">{esc(card.source)}{f" · {esc(card.published)}" if card.published else ""}</span>
      </div>

      <section class="reader-section">
        <h2>AI Synopsis</h2>
        <p>{esc(card.synopsis)}</p>
      </section>

      <section class="reader-section">
        <h2>Technical Context</h2>
        <p>{esc(card.technical_notes)}</p>
      </section>

      <section class="reader-section">
        <h2>Status / Action</h2>
        <p>{esc(card.action)}</p>
      </section>

      <section class="reader-body">
        <h2>Extracted Article Text</h2>
        {body_html}
      </section>

      <div class="card-actions">
        <a class="back-link" href="../index.html">← Back to Briefing</a>
        {ext_html}
      </div>
    </article>
  </div>
{shared_switcher_script()}
</body>
</html>
"""


def build_article_pages(
    sorted_cards: list[BriefingCard], dateline: str, feeds_txt_raw: str
) -> dict[int, str]:
    ARTICLES_OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old_file in ARTICLES_OUT_DIR.glob("*.html"):
        old_file.unlink()

    links_by_idx: dict[int, str] = {}
    fetched_count = 0

    for idx, c in enumerate(sorted_cards):
        prio = c.priority.upper() if c.priority.upper() in {"P1", "P2", "P3", "P4"} else "P3"
        cat = (c.category or "Industry").strip()
        rel_path = f"articles/item-{idx + 1:02d}.html"

        blocks: list[tuple[str, str]] = []
        if fetched_count < MAX_SCRAPED_ARTICLES and c.url.startswith(("https://", "http://")):
            fetched_count += 1
            try:
                blocks = extract_article_blocks(c.url)
            except Exception as exc:
                print(f"[reader-skip] {c.url} -> {exc}")

        page_html = render_article_reader_html(
            c, prio, cat, rel_path, blocks, dateline, feeds_txt_raw
        )
        (ARTICLES_OUT_DIR / f"item-{idx + 1:02d}.html").write_text(page_html, encoding="utf-8")
        links_by_idx[idx] = rel_path

    print(f"[ok]   Built {len(links_by_idx)} in-site reader pages ({fetched_count} URLs fetched).")
    return links_by_idx


def render_html(
    edition: BriefingEdition,
    sorted_cards: list[BriefingCard],
    reader_links: dict[int, str],
    dateline: str,
    updated_utc: str,
    feeds_txt_raw: str,
) -> str:
    esc = html.escape
    counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    categories = set()
    cards_html_parts = []

    for idx, c in enumerate(sorted_cards):
        prio = c.priority.upper() if c.priority.upper() in counts else "P3"
        counts[prio] += 1
        cat = (c.category or "Industry").strip()
        categories.add(cat)
        url = safe_url(c.url)
        reader_href = esc(reader_links[idx], quote=True)
        read_link = (
            f'<a class="ext-link" href="{url}" target="_blank" rel="noopener noreferrer">Source ↗</a>'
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
        <h2 class="headline"><a href="{reader_href}" style="color:inherit;text-decoration:none;">{esc(c.headline)}</a></h2>
        <p class="synopsis">{esc(c.synopsis)}</p>
        <div class="detail-panel" id="{detail_id}" hidden>
          <p class="detail-notes"><strong>Technical Context:</strong> {esc(c.technical_notes)}</p>
        </div>
        <div class="action-box">
          <div class="action-text"><strong>Status / Action:</strong> {esc(c.action)}</div>
          <div class="card-actions">
            <div class="btn-row">
              <a class="reader-btn" href="{reader_href}">In-page view</a>
              <button type="button" class="expand-btn" data-target="{detail_id}" aria-expanded="false">More notes</button>
            </div>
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
    head = shared_theme_styles(
        manifest_uri, icon_uri, f"{edition.title} — {dateline}", feeds_txt_raw, GITHUB_FEEDS_EDIT_URL
    )

    return f"""{head}
<body>
  <div class="shell">
    <header class="hero">
      <div>
        <div class="brand-eyebrow">{esc(dateline)} · Updated {esc(updated_utc)}</div>
        <h1>{esc(edition.title)}</h1>
        <p class="hero-sub">{esc(edition.subtitle)}</p>
      </div>
      <div class="header-actions">
        <div class="style-switcher" role="group" aria-label="Layout style">
          <button type="button" class="style-btn" data-style="console">Console</button>
          <button type="button" class="style-btn" data-style="broadsheet">Broadsheet</button>
          <button type="button" class="style-btn" data-style="glass">Glass</button>
          <button type="button" class="style-btn" data-style="matrix">Matrix</button>
        </div>
        <button type="button" id="reading-toggle" class="theme-btn" aria-pressed="false">Reading</button>
        <button type="button" id="theme-toggle" class="theme-btn">Light</button>
      </div>
    </header>

    <section class="controls" aria-label="Briefing filters">
      <input id="search-input" type="search" placeholder="Search errors, KBs, Intune, OOBE, NCSC, CISA..." autocomplete="off" />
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
{shared_switcher_script()}
  <script>
    (() => {{
      const searchEl = document.getElementById("search-input");
      const cards = Array.from(document.querySelectorAll(".card"));
      const prioBtns = Array.from(document.querySelectorAll(".prio-btn"));
      const catBtns = Array.from(document.querySelectorAll(".cat-btn"));
      const noMatches = document.getElementById("no-matches");
      const visibleCount = document.getElementById("visible-count");

      let activePrio = "ALL";
      let activeCat = "ALL";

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
    feeds, feeds_txt_raw = load_feeds_txt(FEEDS_TXT_FILE)
    items = collect_items(feeds)
    items.extend(collect_cisa_kev(MAX_KEV_ITEMS))
    items.extend(collect_hacker_news(MAX_HN_ITEMS))
    if not items:
        print("No items collected from any feed.")
        return

    now_utc = datetime.now(timezone.utc)
    dateline = now_utc.strftime("%A, %d %B %Y")
    updated_utc = now_utc.strftime("%H:%M UTC")
    print(f"Sending {len(items)} items to {MODEL} in batches of {GEMINI_BATCH_SIZE}...")
    try:
        edition = generate_briefing(items, dateline)
    except Exception as exc:
        print(f"[error] Gemini briefing failed: {exc}")
        if HTML_OUT_FILE.exists():
            print("Keeping existing daily_broadsheet.html intact.")
        return

    priority_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_cards = sorted(
        edition.cards, key=lambda c: priority_order.get(c.priority.upper(), 9)
    )
    reader_links = build_article_pages(sorted_cards, dateline, feeds_txt_raw)
    html_page = render_html(
        edition, sorted_cards, reader_links, dateline, updated_utc, feeds_txt_raw
    )
    HTML_OUT_FILE.write_text(html_page, encoding="utf-8")
    print(f"Done! Wrote {HTML_OUT_FILE.resolve()} with {len(sorted_cards)} cards.")


if __name__ == "__main__":
    main()
