#!/usr/bin/env python3
"""Ping IndexNow (Bing, Yandex, Seznam, Naver…) with pages changed by the last build.

Runs in CI *after* the GitHub Pages deploy, so engines never fetch a page that
is not live yet. build.py writes the URL list to indexnow-urls.txt.
The key file (a905022ea159dd1c848647dadc70ce99.txt) must stay at the site root — it proves we own the host.
"""
import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

KEY = "a905022ea159dd1c848647dadc70ce99"
HOST = "vulnfeed.it"
URL_FILE = "indexnow-urls.txt"


def main():
    if not os.path.exists(URL_FILE):
        print("indexnow: no URL list, nothing to submit")
        return 0
    with open(URL_FILE, encoding="utf-8") as f:
        urls = [u.strip() for u in f if u.strip()][:10000]   # API limit per request
    if not urls:
        print("indexnow: URL list empty")
        return 0
    body = json.dumps({
        "host": HOST,
        "key": KEY,
        "keyLocation": f"https://{HOST}/{KEY}.txt",
        "urlList": urls,
    }).encode()
    req = Request("https://api.indexnow.org/indexnow", data=body,
                  headers={"Content-Type": "application/json; charset=utf-8"})
    try:
        with urlopen(req, timeout=30) as r:
            print(f"indexnow: submitted {len(urls)} URLs → HTTP {r.status}")
            return 0
    except HTTPError as e:
        # 422 = URLs don't match host/key; 429 = too many requests
        print(f"indexnow: HTTP {e.code} {e.read()[:300]!r}")
    except URLError as e:
        print(f"indexnow: network error {e.reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
