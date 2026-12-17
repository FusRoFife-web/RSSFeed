import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import feedparser
from google import genai

FEEDS = [
    # --- UK National Security, Public Sector & Cyber Advisories ---
    "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "https://digital.nhs.uk/feed/cyber-alerts-feed.xml",
    "https://gds.blog.gov.uk/feed/",
    "https://technology.blog.gov.uk/feed/",

    # --- Active Outages, Windows Update Breakage & Security ---
    "https://status.cloud.microsoft/api/feed/mac",
    "https://www.bleepingcomputer.com/feed/",
    "https://www.windowslatest.com/feed/",
    "https://www.reddit.com/r/Intune/hot/.rss",
    "https://www.reddit.com/r/sysadmin/top/.rss?t=day",

    # --- Windows Update, Autopilot, OOBE & Endpoint Specialists ---
    "https://patchmypc.com/blog/feed/",
    "https://call4cloud.nl/feed/",
    "https://oofhours.com/feed/",
    "https://petervanderwoude.nl/feed/",
    "https://deploymentresearch.com/feed/",
    "https://garytown.com/feed/",

    # --- Microsoft Entra, Learn & Release Notes ---
    "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=microsoft-entra-blog",
    "https://entra.news/feed",
    "https://learn.microsoft.com/api/search/rss?search=%22Windows%2011%22%20%22known%20issues%22&locale=en-us",
    "https://learn.microsoft.com/api/search/rss?search=%22Microsoft%20Intune%22%20%22what%27s%20new%22&locale=en-us",

    # --- Apple, Jamf & Android ---
    "https://www.apple.com/newsroom/rss-feed.rss",
    "https://www.jamf.com/blog/rss/",
    "https://developer.android.com/blog/atom.xml",
    "https://developer.android.com/feeds/androidx-release-notes.xml",
]

HTML_OUT_FILE = Path("daily_broadsheet.html")
MAX_ITEMS_PER_FEED = 4
MAX_TOTAL_ITEMS = 32
MODEL = "gemini-3.5-flash-lite"


def fetch_feed_text(url: str) -> str:
    req = Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UKAdminBriefing/1.1",
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*",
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
            raw_xml = fetch_feed_text(url)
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
                "summary": (entry.get("summary") or entry.get("description") or "").strip()[:450],
            })
    return items


def build_html_from_gemini(items: list[dict], dateline: str) -> str:
    client = genai.Client()
    prompt = f"""You are a senior UK enterprise & public-sector endpoint-management systems engineer writing a calm, factual daily operational briefing for IT administrators.
Date: {dateline}

Return a COMPLETE, valid, self-contained HTML5 document (<!DOCTYPE html> through </html>, with NO ```markdown fences).

STRICT EDITORIAL & UI RULES:
1. NO tabloid tone, NO hype, NO clickbait. Keep writing concise, technical, and objective.
2. ORDER ALL CARDS STRICTLY BY PRIORITY TIER (drop duplicate or low-value noise):
   - P1 — CRITICAL: Active outages, broken Windows updates, OOBE/Autopilot blockers, exploited vulnerabilities, urgent UK/NCSC/NHS advisories
   - P2 — BUGS & FIXES: Confirmed bugs, patches, KBs, workarounds, troubleshooting reports
   - P3 — MAJOR UPDATES & CHANGES: New platform capabilities, Intune/Entra/Apple/Android/UK digital changes
   - P4 — UPCOMING & IMPROVEMENTS: Upcoming changes, deprecations, previews, roadmap items
3. EACH CARD MUST have:
   - `data-priority="P1"` (or `P2`, `P3`, `P4`) on the `<article class="card" data-priority="P1">` element so client-side priority filter
