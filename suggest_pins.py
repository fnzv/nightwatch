#!/usr/bin/env python3
"""Suggest CVEs to feature in pinned.json, based on the CISA KEV catalog.

Usage:
    python3 suggest_pins.py                  # print ranked suggestions
    python3 suggest_pins.py --days 14 --top 10
    python3 suggest_pins.py --apply          # append the top suggestions to pinned.json
    python3 suggest_pins.py --report out.md  # also write a markdown report

Stdlib only.  Entries added with --apply get the ACTIVELY EXPLOITED badge, so
they roll off automatically (see PIN_EXPLOITED_TTL_DAYS in build.py).
Review the generated text before publishing: KEV carries no CVSS score.
"""
import argparse
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]

# Products whose compromise tends to matter broadly (edge, identity, infra).
HIGH_VALUE = (
    "linux kernel", "fortinet", "fortigate", "fortimanager", "fortianalyzer", "fortimail",
    "palo alto", "pan-os", "cisco", "ivanti", "f5", "big-ip", "citrix", "netscaler",
    "vmware", "vcenter", "esxi", "sonicwall", "juniper", "barracuda", "exchange",
    "kubernetes", "openssh", "openssl", "nginx", "apache", "gitlab", "teamcity",
    "jenkins", "veeam", "sap netweaver", "microsoft windows", "active directory",
    "drupal", "wordpress", "openstack", "traefik", "docker", "mitel",
)
IMPACT_WORDS = (
    "unauthenticated", "remote code execution", "arbitrary code", "command execution",
    "authentication bypass", "root", "privilege", "takeover", "arbitrary file",
)


def fetch_kev():
    ctx = ssl.create_default_context()
    last = None
    for url in KEV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "nightwatch-pin-suggester"})
            with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
                return json.load(r)
        except Exception as ex:  # try the next mirror
            last = ex
    sys.exit(f"Could not fetch KEV: {last}")


def score(v):
    text = (v.get("shortDescription", "") + " " + v.get("vulnerabilityName", "")).lower()
    prod = (v.get("vendorProject", "") + " " + v.get("product", "")).lower()
    s, why = 0, []
    if v.get("knownRansomwareCampaignUse") == "Known":
        s += 4; why.append("ransomware use")
    if any(k in prod for k in HIGH_VALUE):
        s += 2; why.append("high-value product")
    if "linux kernel" in prod:
        s += 1; why.append("kernel")
    hits = [w for w in IMPACT_WORDS if w in text]
    if hits:
        s += min(len(hits), 3); why.append(", ".join(hits[:3]))
    try:
        due = datetime.strptime(v["dueDate"], "%Y-%m-%d").date()
        added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").date()
        if (due - added).days <= 7:
            s += 1; why.append("short CISA deadline")
    except (KeyError, ValueError):
        pass
    return s, why


def to_entry(v):
    cid = v["cveID"]
    vendor, product = v.get("vendorProject", ""), v.get("product", "")
    notes = v.get("notes", "")
    first = next((p.strip() for p in notes.split(";") if p.strip().startswith("http")
                  and "cisa.gov" not in p and "nvd.nist.gov" not in p), None)
    url = first or f"https://nvd.nist.gov/vuln/detail/{cid}"
    desc = f"{v.get('shortDescription', '')} Added to CISA KEV on {v['dateAdded']}; CISA due date {v.get('dueDate', 'n/a')}."
    if v.get("knownRansomwareCampaignUse") == "Known":
        desc += " Used in ransomware campaigns."
    refs = [url] if first else []
    refs += [f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cid}",
             f"https://nvd.nist.gov/vuln/detail/{cid}"]
    return {
        "id": cid,
        "title": f"{vendor} {product}: {v.get('vulnerabilityName', cid)}".replace(f"{vendor} {product}: {vendor} ", f"{vendor} {product}: ", 1),
        "description": desc,
        "severity": "HIGH",
        "source": "Featured",
        "published": v["dateAdded"] + "T00:00:00Z",
        "references": refs,
        "url": url,
        "affected": [f"{vendor} {product}".strip()],
        "badge": "ACTIVELY EXPLOITED",
        "pinned": True,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=14, help="look back this many days (default 14)")
    ap.add_argument("--top", type=int, default=8, help="how many suggestions (default 8)")
    ap.add_argument("--min-score", type=int, default=3, help="minimum score (default 3)")
    ap.add_argument("--pinned", default="pinned.json")
    ap.add_argument("--apply", action="store_true", help="append suggestions to pinned.json")
    ap.add_argument("--report", help="write a markdown report to this path")
    a = ap.parse_args()

    pinned = []
    if os.path.exists(a.pinned):
        with open(a.pinned, encoding="utf-8") as f:
            pinned = json.load(f)
    have = {e.get("id") for e in pinned}

    cutoff = (datetime.now(timezone.utc).date() - timedelta(days=a.days)).isoformat()
    ranked = []
    for v in fetch_kev().get("vulnerabilities", []):
        if v["dateAdded"] < cutoff or v["cveID"] in have:
            continue
        s, why = score(v)
        if s >= a.min_score:
            ranked.append((s, v["dateAdded"], v, why))
    ranked.sort(key=lambda t: (t[0], t[1]), reverse=True)
    picks = ranked[: a.top]

    lines = [f"# Suggested featured CVEs (KEV, last {a.days} days)", ""]
    if not picks:
        lines.append("No new candidates above the score threshold.")
    for s, _, v, why in picks:
        lines.append(f"- **{v['cveID']}** (score {s}) — {v['vendorProject']} {v['product']}: "
                     f"{v['vulnerabilityName']} — added {v['dateAdded']} — _{'; '.join(why)}_")
    out = "\n".join(lines)
    print(out)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(out + "\n")

    if a.apply and picks:
        pinned = [pinned[0]] + [to_entry(v) for _, _, v, _ in picks] + pinned[1:] if pinned else [to_entry(v) for _, _, v, _ in picks]
        with open(a.pinned, "w", encoding="utf-8") as f:
            json.dump(pinned, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(f"\nAppended {len(picks)} entries to {a.pinned}")


if __name__ == "__main__":
    main()
