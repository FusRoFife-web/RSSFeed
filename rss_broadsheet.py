import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import feedparser
from google import genai

FEEDS = [
    # --- P1: Active Outages, Windows Update Breakage & Security ---
    "https://status.cloud.microsoft/api/feed/mac",
    "https://www.bleepingcomputer.com/feed/",
    "https://www.windowslatest.com/feed/",
    "https://www.reddit.com/r/Intune/hot/.rss",       # Early warning on OOBE, Office sign-in, Intune bugs
    "https://www.reddit.com/r/sysadmin/top/.rss?t=day",  # Active Windows Update & service outages

    # --- P2/P3: Windows Update, Autopilot, OOBE & Endpoint Specialists ---
    "https://patchmypc.com/blog/feed/",               # Rudy Ooms & Intune/Patch My PC team
    "https://call4cloud.nl/feed/",                    # Rudy Ooms deep dives (OOBE, Autopilot, Intune)
    "https://oofhours.com/feed/",                     # Michael Niehaus (Autopilot & OOBE)
    "https://petervanderwoude.nl/feed/",              # Intune & Windows management
    "https://deploymentresearch.com/feed/",           # OSD / ConfigMgr / Intune
    "https://garytown.com/feed/",                     # ConfigMgr / Windows Update / Intune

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
MAX_TOTAL_ITEMS = 30
MODEL = "gemini-3.5-flash-lite"


def fetch_feed_text(url: str) -> str:
    req = Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) EndpointBriefing/1.0",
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
    prompt = f"""You are a senior endpoint-management systems engineer writing a dry, zero-fluff daily operational briefing for IT administrators.
Date: {dateline}

Return a COMPLETE, valid, self-contained HTML5 document (<!DOCTYPE html> through </html>, with NO ```markdown fences).

STRICT EDITORIAL RULES:
1. NO tabloid tone, NO clickbait, NO hype adjectives. Write like a calm, technical incident & release briefing.
2. ORDER ALL CONTENT STRICTLY BY PRIORITY TIER (drop duplicate or low-value fluff items):
   - P1 — CRITICAL: Service Outages, Broken Windows Updates & Active Exploitation (e.g., update install errors, outages, OOBE/Autopilot blockers, zero-days)
   - P2 — KNOWN BUGS, OOBE & FIXES: Confirmed bugs, workarounds, patches, and troubleshooting reports
   - P3 — MAJOR UPDATES & STRUCTURAL CHANGES: New features, policy/architecture changes, Intune/Entra/Apple/Android platform releases
   - P4 — UPCOMING CHANGES & IMPROVEMENTS: Deprecations, preview features, roadmap items
3. FOR EVERY INCLUDED ITEM, provide a crisp, scannable synopsis card containing:
   - Priority badge (P1 / P2 / P3 / P4) and category tag (e.g., Windows Update, OOBE/Autopilot, Outage, Intune, Entra, Apple/Jamf, Android, Security)
   - Exact headline linked to the original article URL
   - **Synopsis:** 2–4 concise, factual sentences summarizing the actual technical substance (what broke or changed, who/what versions or builds are affected)
   - **Status / Fix / Action:** Explicitly state the current status, KB/build/workaround if mentioned in the source, or "Monitor / No fix reported yet" if none is given.
4. Keep the CSS clean, executive, and readable: crisp white/light-slate cards on a subtle neutral background, clear color-coded left borders for P1 (crimson), P2 (amber), P3 (blue), P4 (slate), clean sans-serif typography, and a compact top summary bar showing item counts per priority.

Items:
{json.dumps(items, indent=2)}
"""
    response = client.models.generate_content(
        model=MODEL,
        contents=prompt,
    )
    text = (response.text or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def main() -> None:
    items = collect_items()
    if not items:
        print("No items collected from any feed.")
        return

    dateline = datetime.now(timezone.utc).strftime("%A, %d %B %Y")
    print(f"Sending {len(items)} items to {MODEL}...")
    html_page = build_html_from_gemini(items, dateline)
    HTML_OUT_FILE.write_text(html_page, encoding="utf-8")
    print(f"Done! Open {HTML_OUT_FILE.resolve()} in your browser.")


if __name__ == "__main__":
    main()
