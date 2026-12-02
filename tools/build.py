#!/usr/bin/env python3
"""Rebuild the dataset from the vendors' own security advisories.

    python tools/build.py                 # the current and previous month (what the daily job runs)
    python tools/build.py 2024-01         # every month from January 2024 to now
    python tools/build.py 2026-03 2026-05 # just those months

For each month in range it writes data/monthly/YYYY-MM.csv, then regenerates the combined files
(data/vulnerabilities.csv and .json, data/exploited.csv, data/summary.csv) from every monthly file.

If any source fails, nothing is written and the exit code is 1: a month with Chrome missing would
look like a quiet month, which is worse than no update. Standard library only.
"""

import csv
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
MONTHLY = DATA / "monthly"
FIRST_MONTH = "2024-01"  # Apple's security releases page starts here; see METHODOLOGY.md

FIELDS = ["date", "product", "vendor", "id", "severity", "exploited", "fixed_in", "advisory", "title", "url"]
SEVERITIES = ("low", "medium", "high", "critical")
CVE = r"CVE-\d{4}-\d+"
USER_AGENT = "mac-vulnerabilities dataset (+https://github.com/Yuix-Networks/mac-vulnerabilities)"


class SourceError(Exception):
    pass


# MARK: - Fetching

def fetch(url, tries=3):
    headers = {"User-Agent": USER_AGENT}
    if url.startswith("https://api.github.com/") and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
                return response.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == tries - 1 or (isinstance(error, urllib.error.HTTPError) and error.code == 404):
                raise SourceError(f"{url}: {error}") from error
            time.sleep(2 * (attempt + 1))


def text_of(markup):
    markup = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", markup)
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", markup))).strip()


def version_key(version):
    return [int(part) for part in re.findall(r"\d+", version)]


def month_of(day):
    return day[:7]


def months_between(first, last):
    year, month = int(first[:4]), int(first[5:])
    out = []
    while f"{year:04d}-{month:02d}" <= last:
        out.append(f"{year:04d}-{month:02d}")
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)
    return out


def row(day, product, vendor, fix_id, severity, exploited, fixed_in, advisory, title, url):
    return {"date": day, "product": product, "vendor": vendor, "id": fix_id, "severity": severity or "",
            "exploited": "yes" if exploited else "", "fixed_in": fixed_in, "advisory": advisory,
            "title": re.sub(r"\s+", " ", title or "").strip()[:300], "url": url}


# MARK: - Apple (macOS, Safari, Xcode)

APPLE_INDEX = "https://support.apple.com/en-us/100100"
APPLE_PRODUCTS = [(r"^macOS\b", "macOS"), (r"^Safari\b", "Safari"), (r"^Xcode\b", "Xcode")]
APPLE_EXPLOITED = re.compile(r"Apple is aware of a report that this issue may have been exploited", re.I)


def apple_index(index_html, months):
    """(name, product, url, date) of the Mac rows released in `months`."""
    found = []
    for tr in re.findall(r"(?s)<tr>(.*?)</tr>", index_html):
        cells = re.findall(r"(?s)<td[^>]*>(.*?)</td>", tr)
        if len(cells) < 3:
            continue
        when = re.search(r"\d{1,2} [A-Z][a-z]{2} \d{4}", text_of(cells[-1]))
        link = re.search(r'href="([^"]+)"[^>]*>(.*?)</a>', cells[0], re.S)
        if not when or not link:
            continue  # no date, or "This update has no published CVE entries."
        day = datetime.strptime(when.group(), "%d %b %Y").date().isoformat()
        name = text_of(link.group(2))
        product = next((p for pattern, p in APPLE_PRODUCTS if re.search(pattern, name)), None)
        if product and month_of(day) in months:
            url = link.group(1) if link.group(1).startswith("http") else "https://support.apple.com" + link.group(1)
            found.append((name, product, url, day))
    return found


def apple_entries(page_html):
    """[(component, impact, [CVEs], exploited)] from one advisory page, in page order."""
    body = page_html.split("Additional recognition")[0]
    entries, component, current = [], "", None
    for tag, inner in re.findall(r"(?s)<(h2|h3|p)\b[^>]*>(.*?)</\1>", body):
        text = text_of(inner)
        if tag == "h3":
            component = text
        elif tag == "h2":
            component = ""
        elif text.startswith("Impact:"):
            current = {"component": component, "impact": text.removeprefix("Impact:").strip(),
                       "cves": [], "exploited": bool(APPLE_EXPLOITED.search(text))}
            entries.append(current)
        elif current is not None:
            current["exploited"] |= bool(APPLE_EXPLOITED.search(text))
            current["cves"] += [c for c in re.findall(CVE, text) if c not in current["cves"]]
    return [e for e in entries if e["cves"]]


def apple(months, get=fetch):
    rows = []
    for name, product, url, day in apple_index(get(APPLE_INDEX), months):
        entries = apple_entries(get(url))
        if not entries:
            raise SourceError(f"{url}: no CVE found on Apple's page for {name}")
        version = name.removeprefix("macOS ") if product == "macOS" else re.sub(r"^(Safari|Xcode)\s+", "", name)
        for entry in entries:
            title = f"{entry['component']}: {entry['impact']}" if entry["component"] else entry["impact"]
            for cve in entry["cves"]:
                rows.append(row(day, product, "Apple", cve, None, entry["exploited"], version, name, title, url))
    return rows


# MARK: - Mozilla (Firefox, Firefox ESR, Thunderbird)

MOZ_LIST = "https://api.github.com/repos/mozilla/foundation-security-advisories/contents/announce/{year}"
MOZ_RAW = "https://raw.githubusercontent.com/mozilla/foundation-security-advisories/main/announce/{year}/{name}"
MOZ_PAGE = "https://www.mozilla.org/en-US/security/advisories/{slug}/"
MOZ_IMPACT = {"critical": "critical", "high": "high", "moderate": "medium", "low": "low"}


def mozilla_file(name, text):
    announced = re.search(r"(?m)^announced:\s*(.+?)\s*$", text)
    fixed = re.search(r"(?ms)^fixed_in:\s*\n((?:\s*-\s*.+\n)+)", text)
    if not (announced and fixed):
        raise SourceError(f"{name}: no announced or fixed_in")
    # "November 24, 2026", sometimes "January 23rd, 2024" or "Sep 3, 2024"
    announced_text = re.sub(r"(\d)(st|nd|rd|th)\b", r"\1", announced.group(1).strip("'\""))
    for pattern in ("%B %d, %Y", "%b %d, %Y", "%B %d %Y", "%Y-%m-%d"):
        try:
            day = datetime.strptime(announced_text, pattern).date().isoformat()
            break
        except ValueError:
            continue
    else:
        raise SourceError(f"{name}: unreadable date {announced_text!r}")
    products = [line.strip()[1:].strip() for line in fixed.group(1).splitlines() if line.strip()]
    fixes = []
    blocks = re.split(rf"(?m)^  ({CVE}):\s*$", text)
    for cve, block in zip(blocks[1::2], blocks[2::2]):
        impact = re.search(r"(?m)^\s+impact:\s*(\w+)", block)
        title = re.search(r"(?m)^\s+title:\s*(.+)$", block)
        fixes.append({
            "id": cve,
            "severity": MOZ_IMPACT.get(impact.group(1).lower()) if impact else None,
            "title": title.group(1).strip().strip("'\"") if title else "",
            "exploited": bool(re.search(r"exploited in the wild|aware of (?:reports? of )?(?:\w+ )?exploit", block, re.I)),
        })
    slug = name.removesuffix(".yml")
    return {"day": day, "products": products, "fixes": fixes,
            "advisory": "MFSA " + slug.removeprefix("mfsa"), "url": MOZ_PAGE.format(slug=slug)}


def mozilla(months, get=fetch):
    rows = []
    for year in sorted({m[:4] for m in months}):
        listing = json.loads(get(MOZ_LIST.format(year=year)))
        for item in listing:
            if not re.fullmatch(r"mfsa\d{4}-\d+\.yml", item["name"]):
                continue
            advisory = mozilla_file(item["name"], get(MOZ_RAW.format(year=year, name=item["name"])))
            if month_of(advisory["day"]) not in months:
                continue
            for product in advisory["products"]:
                match = re.fullmatch(r"(Firefox|Thunderbird)( ESR)? (\d[\d.]*)", product)
                if not match:
                    continue  # Firefox for iOS / Android, Focus, Mozilla VPN: not Mac apps
                name = "Firefox ESR" if match.group(1) == "Firefox" and match.group(2) else match.group(1)
                for fix in advisory["fixes"]:
                    rows.append(row(advisory["day"], name, "Mozilla", fix["id"], fix["severity"], fix["exploited"],
                                    match.group(3), advisory["advisory"], fix["title"], advisory["url"]))
    return rows


# MARK: - Google Chrome

CHROME_FEED = ("https://chromereleases.googleblog.com/feeds/posts/default/-/Desktop%20Update"
               "?max-results=150&start-index={start}")
ATOM = {"a": "http://www.w3.org/2005/Atom"}


def chrome_post(entry):
    """Rows of one 'Stable Channel Update for Desktop' post, or [] for any other post."""
    if (entry.findtext("a:title", "", ATOM) or "").strip() != "Stable Channel Update for Desktop":
        return []
    day = (entry.findtext("a:published", "", ATOM) or "")[:10]
    content = text_of(entry.findtext("a:content", "", ATOM) or "")
    cves = list(dict.fromkeys(re.findall(CVE, content)))
    if not cves:
        return []
    mac = re.search(r"updated to ([0-9./]+) for [^.]*?\bMac\b", content) or \
        re.search(r"(\d+\.\d+\.\d+\.\d+)(?:/\.?\d+)? for (?:Windows(?:, | and | ?/ ?))?Mac", content) or \
        re.search(r"(\d+\.0\.\d+\.\d+)", content)
    version = re.match(r"\d+\.\d+\.\d+\.\d+", mac.group(1)) if mac else None
    if not version:
        raise SourceError(f"Chrome post of {day} names no version")
    described = {c: (s.lower(), t) for s, c, t in re.findall(rf"\b(Critical|High|Medium|Low) ({CVE}): ([^.\[]+)", content)}
    exploited = set(re.findall(rf"exploit for ({CVE}) exists in the wild", content))
    link = next((l.get("href") for l in entry.findall("a:link", ATOM) if l.get("rel") == "alternate"), "")
    return [row(day, "Google Chrome", "Google", c, described.get(c, (None, ""))[0], c in exploited, version.group(),
                f"Chrome {version.group()}", described.get(c, (None, ""))[1], link) for c in cves]


def chrome(months, get=fetch):
    rows, start = [], 1
    while True:
        root = ET.fromstring(get(CHROME_FEED.format(start=start)))
        entries = root.findall("a:entry", ATOM)
        if not entries:
            raise SourceError(f"Chrome feed ended before {months[0]}")
        for entry in entries:
            if month_of(entry.findtext("a:published", "", ATOM) or "") in months:
                rows += chrome_post(entry)
        oldest = min((e.findtext("a:published", "", ATOM) or "")[:7] for e in entries)
        if oldest < months[0]:
            return rows
        start += len(entries)


# MARK: - Open-source apps (GitHub security advisories)

GITHUB_APPS = [
    # product, vendor, repository, packages to leave out (a server or extension, not the Mac app)
    ("Visual Studio Code", "Microsoft", "microsoft/vscode", r"marketplace|copilot"),
    ("Zed", "Zed Industries", "zed-industries/zed", None),
    ("KeePassXC", "KeePassXC", "keepassxreboot/keepassxc", None),
    ("Joplin", "Joplin", "laurent22/joplin", r"server"),
]
GITHUB_ADVISORIES = "https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100&page={page}"


def fixed_versions(patched):
    """'1.136.2', '>= v3.7', '2.8.0, 2.7.11' -> versions; [] when unclear."""
    versions = []
    for part in (patched or "").split(","):
        version = re.sub(r"^\s*(?:>=)?\s*v?", "", part).strip()
        if not re.fullmatch(r"\d+(\.\d+)*", version):
            return []
        versions.append(version)
    return versions


def github_app(product, vendor, advisories, months, exclude=None):
    rows = []
    for item in advisories:
        day = (item.get("published_at") or "")[:10]
        if item.get("withdrawn_at") or month_of(day) not in months:
            continue
        vulns = [v for v in item.get("vulnerabilities") or []
                 if not (exclude and re.search(exclude, " ".join(filter(None, (
                     (v.get("package") or {}).get("ecosystem"), (v.get("package") or {}).get("name")))), re.I))]
        fixed = sorted({v for vuln in vulns for v in fixed_versions(vuln.get("patched_versions"))},
                       key=version_key, reverse=True)
        if not fixed:
            continue  # only excluded packages, or no version of the app fixes it
        severity = item.get("severity") if item.get("severity") in SEVERITIES else None
        rows.append(row(day, product, vendor, item.get("cve_id") or item["ghsa_id"], severity, False,
                        ", ".join(fixed), item["ghsa_id"], item.get("summary"), item.get("html_url") or ""))
    return rows


def github(months, get=fetch):
    rows = []
    for product, vendor, repo, exclude in GITHUB_APPS:
        advisories, page = [], 1
        while True:
            batch = json.loads(get(GITHUB_ADVISORIES.format(repo=repo, page=page)))
            advisories += batch
            if len(batch) < 100:
                break
            page += 1
        rows += github_app(product, vendor, advisories, months, exclude)
    return rows


# MARK: - VLC

VLC_INDEX = "https://www.videolan.org/security/"


def vlc(months, get=fetch):
    rows = []
    for link in dict.fromkeys(re.findall(r'href="(sb-vlc\d+\.html)"', get(VLC_INDEX))):
        url = VLC_INDEX + link
        text = text_of(get(url))
        when = re.search(r"Date\s*:\s*([A-Z][a-z]+ \d{4})", text)
        if not when:
            continue
        month = datetime.strptime(when.group(1), "%B %Y").strftime("%Y-%m")
        if month < months[0]:
            break  # newest first
        if month not in months:
            continue
        fixed = re.search(r"(?:addressed|fixed) in VLC media player (\d[\d.]*\d)", text)
        bulletin = re.search(r"ID\s*:\s*(VideoLAN-SB-VLC-\d+)", text)
        summary = re.search(r"Summary\s*:\s*(.+?)\s+Date\s*:", text)
        advisory = bulletin.group(1) if bulletin else link.removesuffix(".html")
        severity = "high" if re.search(r"code execution", text, re.I) else None
        for fix in list(dict.fromkeys(re.findall(CVE, text))) or [advisory]:
            rows.append(row(month, "VLC media player", "VideoLAN", fix, severity, False,
                            fixed.group(1) if fixed else "", advisory, summary.group(1) if summary else "", url))
    return rows


SOURCES = {"Apple": apple, "Mozilla": mozilla, "Google Chrome": chrome, "GitHub": github, "VLC": vlc}


# MARK: - Writing

def dedupe(rows):
    """One row per product, fix and fixed version; the worst severity and any 'exploited' win."""
    out = {}
    for r in rows:
        key = (r["product"], r["id"], r["fixed_in"])
        seen = out.get(key)
        if seen is None:
            out[key] = dict(r)
            continue
        if r["severity"] and (not seen["severity"] or SEVERITIES.index(r["severity"]) > SEVERITIES.index(seen["severity"])):
            seen["severity"] = r["severity"]
        seen["exploited"] = seen["exploited"] or r["exploited"]
        seen["title"] = seen["title"] or r["title"]
    return sorted(out.values(), key=lambda r: (r["date"], r["product"], version_key(r["fixed_in"]), r["id"]),
                  reverse=True)


def write_csv(path, rows, fields=FIELDS):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def summary(rows):
    """One line per month and product: distinct fixes, how many critical/high, how many exploited."""
    groups = {}
    for r in rows:
        groups.setdefault((r["date"][:7], r["product"], r["vendor"]), []).append(r)
    out = []
    for (month, product, vendor), items in groups.items():
        by_id = {}
        for r in items:
            seen = by_id.setdefault(r["id"], {"severity": "", "exploited": False})
            if r["severity"] and (not seen["severity"] or SEVERITIES.index(r["severity"]) > SEVERITIES.index(seen["severity"])):
                seen["severity"] = r["severity"]
            seen["exploited"] |= bool(r["exploited"])
        rated = any(v["severity"] for v in by_id.values())
        out.append({
            "month": month, "product": product, "vendor": vendor, "fixes": len(by_id),
            "critical": sum(v["severity"] == "critical" for v in by_id.values()) if rated else "",
            "high": sum(v["severity"] == "high" for v in by_id.values()) if rated else "",
            "exploited": sum(v["exploited"] for v in by_id.values()),
            "releases": len({r["fixed_in"] for r in items}),
        })
    # Newest month first; within a month, the most fixes first, then by name.
    out.sort(key=lambda r: r["product"])
    return sorted(out, key=lambda r: (r["month"], r["fixes"]), reverse=True)


def regenerate():
    """The combined files, from every monthly file."""
    rows = []
    for path in sorted(MONTHLY.glob("*.csv"), reverse=True):
        rows += read_csv(path)
    write_csv(DATA / "vulnerabilities.csv", rows)
    (DATA / "vulnerabilities.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    write_csv(DATA / "exploited.csv", [r for r in rows if r["exploited"]])
    write_csv(DATA / "summary.csv", summary(rows),
              ["month", "product", "vendor", "fixes", "critical", "high", "exploited", "releases"])
    return rows


def build(months, sources=None, log=print):
    rows, failed = [], []
    for name, source in (sources or SOURCES).items():
        try:
            found = source(months)
            rows += found
            log(f"{name}: {len(found)} rows")
        except Exception as error:  # report every broken source, then refuse to write
            failed.append(name)
            log(f"{name}: FAILED ({error})")
    return dedupe(rows), failed


def main(argv):
    today = date.today()
    this_month = today.strftime("%Y-%m")
    if argv:
        first = argv[0]
        last = argv[1] if len(argv) > 1 else this_month
    else:
        previous = date(today.year - 1, 12, 1) if today.month == 1 else date(today.year, today.month - 1, 1)
        first, last = previous.strftime("%Y-%m"), this_month
    for value in (first, last):
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", value):
            sys.exit(f"not a YYYY-MM month: {value}")
    if first < FIRST_MONTH:
        sys.exit(f"the dataset starts at {FIRST_MONTH} (see METHODOLOGY.md)")
    months = months_between(first, min(last, this_month))
    print(f"building {months[0]} .. {months[-1]}")

    rows, failed = build(months)
    if failed:
        sys.exit(f"not written: {', '.join(failed)} failed")
    for month in months:
        month_rows = [r for r in rows if r["date"][:7] == month]
        write_csv(MONTHLY / f"{month}.csv", month_rows)
        print(f"{month}: {len(month_rows)} rows")
    total = regenerate()
    (DATA / "UPDATED").write_text(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + "\n")
    print(f"total: {len(total)} rows")


if __name__ == "__main__":
    main(sys.argv[1:])
