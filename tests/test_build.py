"""The parsers and the writing, without the network."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import build  # noqa: E402

MONTHS = ["2026-11"]

MFSA = """## mfsa2026-131.yml
announced: November 24th, 2026
impact: critical
fixed_in:
- Firefox 161
- Firefox ESR 153.8
- Firefox for iOS 161
title: test
advisories:
  CVE-2026-1:
    title: 'Use-after-free in the DOM'
    impact: critical
    description: Mozilla is aware of reports of this being exploited in the wild.
  CVE-2026-2:
    title: Overflow
    impact: moderate
"""

CHROME = """<feed xmlns="http://www.w3.org/2005/Atom">
<entry><published>2026-11-09T10:00:00Z</published><title>Stable Channel Update for Desktop</title>
<content type="html">The Stable channel has been updated to 157.0.8103.50/.51 for Windows, Mac and Linux.
[$5000][1] Critical CVE-2026-10: Use after free in V8. Reported by X. [$1000][2] High CVE-2026-11: Bad cast in Blink.
Google is aware that an exploit for CVE-2026-10 exists in the wild.</content>
<link rel="alternate" href="https://chromereleases.googleblog.com/2026/11/a.html"/></entry>
<entry><published>2026-11-05T10:00:00Z</published><title>Extended Stable Updates for Desktop</title>
<content type="html">High CVE-2026-12: other.</content></entry>
<entry><published>2026-10-28T10:00:00Z</published><title>Stable Channel Update for Desktop</title>
<content type="html">updated to 156.0.1.2 for Mac. High CVE-2026-9: old.</content></entry>
</feed>"""

APPLE_INDEX = """<table>
<tr><td><a href="/en-us/149719">macOS Tahoe 26.7.3</a></td><td>macOS Tahoe</td><td>09 Nov 2026</td></tr>
<tr><td><a href="/en-us/149600">iOS 27.2.1 and iPadOS 27.2.1</a></td><td>iPhone</td><td>09 Nov 2026</td></tr>
<tr><td>HomeView 27.2 This update has no published CVE entries.</td><td>x</td><td>12 Nov 2026</td></tr>
<tr><td><a href="/en-us/149522">macOS Tahoe 26.7.2</a></td><td>macOS Tahoe</td><td>26 Oct 2026</td></tr>
</table>"""

APPLE_PAGE = """<h2>macOS Tahoe 26.7.3</h2><h3>Kernel</h3><p>Available for: macOS Tahoe</p>
<p>Impact: An app may gain root privileges. Apple is aware of a report that this issue may have been exploited.</p>
<p>Description: Fixed.</p><p>CVE-2026-30: Apple</p>
<h3>WebKit</h3><p>Available for: macOS Tahoe</p><p>Impact: Web content may crash Safari</p>
<p>Description: Fixed.</p><p>CVE-2026-31: someone</p><p>CVE-2026-32</p>
<h2>Additional recognition</h2><h3>Foo</h3><p>Impact: x</p><p>CVE-2026-99</p>"""


def test_mozilla_rows_per_branch_with_each_cves_title_and_impact():
    listing = json.dumps([{"name": "mfsa2026-131.yml"}, {"name": "README.md"}])
    pages = {build.MOZ_LIST.format(year="2026"): listing,
             build.MOZ_RAW.format(year="2026", name="mfsa2026-131.yml"): MFSA}
    rows = build.mozilla(MONTHS, get=pages.__getitem__)
    assert {(r["product"], r["fixed_in"]) for r in rows} == {("Firefox", "161"), ("Firefox ESR", "153.8")}
    first = next(r for r in rows if r["id"] == "CVE-2026-1" and r["product"] == "Firefox")
    assert (first["date"], first["severity"], first["exploited"]) == ("2026-11-24", "critical", "yes")
    assert first["title"] == "Use-after-free in the DOM"
    assert next(r for r in rows if r["id"] == "CVE-2026-2")["severity"] == "medium"


@pytest.mark.parametrize("announced", ["Sep 3, 2024", "September 3rd, 2024", "September 3, 2024"])
def test_mozilla_dates(announced):
    text = MFSA.replace("November 24th, 2026", announced)
    assert build.mozilla_file("mfsa2024-1.yml", text)["day"] == "2024-09-03"


def test_chrome_stable_posts_only_and_paging_stops_before_the_range():
    rows = build.chrome(MONTHS, get=lambda url: CHROME)
    assert [(r["id"], r["severity"], r["exploited"], r["fixed_in"]) for r in rows] == [
        ("CVE-2026-10", "critical", "yes", "157.0.8103.50"),
        ("CVE-2026-11", "high", "", "157.0.8103.50"),
    ]
    assert rows[1]["title"] == "Bad cast in Blink"


def test_apple_takes_the_months_mac_releases_and_skips_recognition():
    pages = {build.APPLE_INDEX: APPLE_INDEX, "https://support.apple.com/en-us/149719": APPLE_PAGE}
    rows = build.apple(MONTHS, get=pages.__getitem__)
    assert [r["id"] for r in rows] == ["CVE-2026-30", "CVE-2026-31", "CVE-2026-32"]
    assert rows[0]["exploited"] == "yes" and rows[1]["exploited"] == ""
    assert rows[0]["title"].startswith("Kernel: An app may gain root")
    assert rows[0]["fixed_in"] == "Tahoe 26.7.3"


def test_github_skips_unversioned_and_excluded_packages():
    advisories = [
        {"ghsa_id": "GHSA-a", "cve_id": "CVE-2026-20", "severity": "high", "published_at": "2026-11-10T00:00:00Z",
         "html_url": "https://github.com/x/y/security/advisories/GHSA-a", "summary": "RCE",
         "vulnerabilities": [{"package": {"name": "app"}, "patched_versions": ">= v1.2.3"}]},
        {"ghsa_id": "GHSA-b", "cve_id": None, "severity": "medium", "published_at": "2026-11-11T00:00:00Z",
         "html_url": "https://github.com/x/y/security/advisories/GHSA-b", "summary": "server bug",
         "vulnerabilities": [{"package": {"name": "joplin-server"}, "patched_versions": "3.7.3"}]},
        {"ghsa_id": "GHSA-c", "cve_id": None, "severity": "low", "published_at": "2026-11-11T00:00:00Z",
         "html_url": "https://github.com/x/y/security/advisories/GHSA-c", "summary": "no version",
         "vulnerabilities": [{"package": {"name": "app"}, "patched_versions": None}]},
    ]
    rows = build.github_app("App", "Vendor", advisories, MONTHS, exclude=r"server")
    assert [(r["id"], r["fixed_in"]) for r in rows] == [("CVE-2026-20", "1.2.3")]


def test_dedupe_keeps_the_worst_severity_and_exploited():
    a = build.row("2026-11-01", "P", "V", "CVE-1", "medium", False, "1.0", "A", "t", "u")
    b = build.row("2026-11-01", "P", "V", "CVE-1", "critical", True, "1.0", "A", "", "u")
    [merged] = build.dedupe([a, b])
    assert (merged["severity"], merged["exploited"], merged["title"]) == ("critical", "yes", "t")


def test_summary_counts_a_fix_once_across_releases():
    rows = [build.row("2026-11-01", "P", "V", "CVE-1", "critical", True, "1.0", "A", "", "u"),
            build.row("2026-11-02", "P", "V", "CVE-1", "critical", True, "0.9.5", "B", "", "u"),
            build.row("2026-11-02", "P", "V", "CVE-2", "high", False, "0.9.5", "B", "", "u")]
    [line] = build.summary(rows)
    assert (line["fixes"], line["critical"], line["high"], line["exploited"], line["releases"]) == (2, 1, 1, 1, 2)


def test_a_failed_source_is_reported():
    rows, failed = build.build(MONTHS, sources={"ok": lambda m: [], "broken": lambda m: 1 / 0}, log=lambda s: None)
    assert failed == ["broken"]


def test_months_between_crosses_years():
    assert build.months_between("2025-11", "2026-02") == ["2025-11", "2025-12", "2026-01", "2026-02"]
