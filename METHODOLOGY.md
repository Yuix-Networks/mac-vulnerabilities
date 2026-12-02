# How the data is built

`tools/build.py` reads each vendor's own security advisories, turns every fix into a row, and
writes one CSV per month. It uses nothing but the Python standard library.

## Sources

| Products | Source | What one advisory is |
|---|---|---|
| macOS, Safari, Xcode | [Apple security releases](https://support.apple.com/en-us/100100), then each release's own page | One release (e.g. *macOS Tahoe 26.7.3*), listing each fixed component with its CVEs |
| Google Chrome | [Chrome Releases](https://chromereleases.googleblog.com/search/label/Desktop%20Update), posts titled *Stable Channel Update for Desktop* | One stable update, listing CVEs with Google's severity |
| Firefox, Firefox ESR, Thunderbird | [mozilla/foundation-security-advisories](https://github.com/mozilla/foundation-security-advisories) (`announce/<year>/mfsa*.yml`) | One MFSA per release branch, each CVE with its own impact |
| Visual Studio Code, Zed, KeePassXC, Joplin | Each project's [GitHub security advisories](https://docs.github.com/en/code-security/security-advisories) | One advisory per hole |
| VLC media player | [VideoLAN security bulletins](https://www.videolan.org/security/) | One bulletin per release |

## Rules

- **A row is one fix in one fixed release.** The same CVE fixed in macOS Sequoia, Sonoma and Tahoe
  is three rows; so is a Firefox CVE fixed in Firefox and two ESR branches. To count holes rather
  than patches, count distinct `id` per `product` (that is what `summary.csv` does).
- **`id`** is the CVE ID. Where a GitHub advisory or a VideoLAN bulletin has no CVE, it is the
  advisory's own ID (`GHSA-…`, `VideoLAN-SB-VLC-…`).
- **`severity`** is the vendor's rating, mapped to `low` / `medium` / `high` / `critical`
  (Mozilla's *moderate* is `medium`). It is empty where the vendor doesn't rate each fix: Apple
  never does, and Chrome sometimes lists a CVE without one. VideoLAN bulletins that mention code
  execution are `high`; others are empty.
- **`exploited`** is `yes` only when the vendor itself says so: Apple's *"may have been exploited"*,
  Google's *"an exploit for CVE-… exists in the wild"*, Mozilla's *"exploited in the wild"*. No
  third-party list (CISA KEV, news reports) is mixed in, so the column is conservative.
- **`fixed_in`** is the first version with the fix. For macOS it includes the release name
  (`Tahoe 26.7.3`); for Firefox ESR the ESR version.
- **Left out:** the same vendors' other products (iOS, Android, Firefox for iOS, servers,
  extensions), Chrome's Extended Stable and Beta posts, GitHub advisories whose patched version
  isn't a plain version number, and Apple's *Additional recognition* sections (credits, not fixes).
- **Dates** are the advisory's release date. VideoLAN gives only a month, so VLC rows have `YYYY-MM`.

## Coverage

From **January 2024**: Apple's main security releases page starts there, and every source is cut at
the same date so months compare fairly. Earlier years can be added by reading Apple's archive pages.

## Updating

The *Daily refresh* workflow rebuilds the current and previous month every day and commits only when
something changed. Earlier monthly files are never rewritten by it. If any source fails, the build
writes nothing and the workflow fails, because a month with one vendor missing would look like a quiet
month. A rebuild that would shrink the dataset by more than 2% is refused as well.

## Known limits

- Vendors edit advisories after publishing (late CVE assignments, extra credits). The daily job
  picks these up for two months; older months keep what was published then.
- Chrome's CVE titles come from Google's post; a few CVEs (four so far) are listed there without one.
- Severity scales differ between vendors; compare `critical` counts within one vendor.
