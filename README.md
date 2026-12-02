# mac-vulnerabilities

Every security hole fixed in **macOS and popular Mac apps** since January 2024, one row per fix,
taken straight from the vendors' own advisories and **rebuilt every day**.

macOS · Safari · Xcode · Google Chrome · Firefox · Firefox ESR · Thunderbird · Visual Studio Code ·
Zed · KeePassXC · Joplin · VLC

```
date,product,vendor,id,severity,exploited,fixed_in,advisory,title,url
2026-11-09,Google Chrome,Google,CVE-2026-125350,high,yes,157.0.8103.50,Chrome 157.0.8103.50,Use after free in XML,https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_018223192.html
2026-11-09,macOS,Apple,CVE-2026-113968,,,Golden Gate 27.2.1,macOS Golden Gate 27.2.1,AirPlay: An attacker in Bluetooth range may be able to bypass the rate limit on pairing code attempts,https://support.apple.com/en-us/149718
```

Each vendor publishes its fixes in its own format: a web page per release (Apple), blog posts
(Chrome), YAML in a Git repository (Mozilla), an API (GitHub). Answering *"which holes did my
Mac's apps get fixed this month, and were any already exploited?"* means reading all of them.
This repository does that and keeps the answer as plain CSV.

## The files

| Path | What it is |
|---|---|
| [`data/vulnerabilities.csv`](data/vulnerabilities.csv) | Every row, newest first. Also as [`vulnerabilities.json`](data/vulnerabilities.json). |
| [`data/exploited.csv`](data/exploited.csv) | Only the holes the vendor said were exploited before the fix: the zero-days. |
| [`data/summary.csv`](data/summary.csv) | One line per month and product: distinct fixes, critical, high, exploited, releases. |
| `data/monthly/YYYY-MM.csv` | One file per month. |
| `data/UPDATED` | When the last build ran (UTC). |

| Column | Meaning |
|---|---|
| `date` | Release date of the fix (`YYYY-MM` for VLC, whose bulletins give only a month) |
| `product`, `vendor` | e.g. `Firefox ESR`, `Mozilla` |
| `id` | CVE ID, or the advisory's own ID when there is no CVE |
| `severity` | The vendor's rating: `low`, `medium`, `high`, `critical`; empty where the vendor doesn't rate (Apple) |
| `exploited` | `yes` when the vendor says attackers were already using it |
| `fixed_in` | First version with the fix (`Tahoe 26.7.3`, `157.0.8103.50`, `153.8`) |
| `advisory`, `url` | The vendor's advisory and its link |
| `title` | The vendor's description (Apple: `Component: impact`) |

A CVE fixed in several releases (macOS Sequoia and Tahoe, Firefox and its ESR branches) is one row
per release. To count holes, count distinct `id` per `product`, as `summary.csv` does. The details
are in [METHODOLOGY.md](METHODOLOGY.md).

## Use it

The raw links work directly:

```python
import pandas as pd

url = "https://raw.githubusercontent.com/Yuix-Networks/mac-vulnerabilities/main/data/"
fixes = pd.read_csv(url + "vulnerabilities.csv")
zero_days = pd.read_csv(url + "exploited.csv")
print(zero_days[["date", "product", "id", "fixed_in"]].head())
```

```sh
# Is my Chrome older than a fix for an exploited hole?
curl -s https://raw.githubusercontent.com/Yuix-Networks/mac-vulnerabilities/main/data/exploited.csv \
  | grep "Google Chrome" | head
```

## What it shows

From [`summary.csv`](data/summary.csv), distinct fixes per year (2026 to December 1):

| | 2024 | 2025 | 2026 |
|---|---:|---:|---:|
| Google Chrome | 241 | 193 | 4,403 |
| macOS | 536 | 705 | 1,154 |
| Thunderbird | 128 | 164 | 1,046 |
| Firefox | 173 | 174 | 1,016 |
| Safari | 56 | 94 | 144 |

Each month's numbers, explained for people rather than spreadsheets, are in the
[Mac app security report](https://www.tidymymac.com/security-report/). To check one app version
against this data, there is a free [Mac app vulnerability checker](https://www.tidymymac.com/tools/mac-app-vulnerability-checker/).

## Build it yourself

```sh
python tools/build.py               # the current and previous month
python tools/build.py 2024-01       # everything from January 2024
pip install pytest && pytest -q     # the parsers, against saved samples
```

Python 3.11 or later, standard library only. `GITHUB_TOKEN` in the environment raises GitHub's
API limit. If any source fails, nothing is written.

## Licence

- **Data** (`data/`): [CC BY 4.0](LICENSE). Use it for anything, commercial included; credit
  *"mac-vulnerabilities by Yuix Networks"* with a link to this repository. The `title` texts are
  the vendors' own words and each row links to its source.
- **Code** (`tools/`, `tests/`): [MIT](LICENSE-CODE).

Maintained by [Yuix Networks](https://yuix.org), the makers of
[Tidy My Mac](https://www.tidymymac.com/). Found a parsing mistake or want another app covered?
Open an issue.
