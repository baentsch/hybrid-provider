#!/usr/bin/env python3
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
"""Check every link in this repository: outward URLs and links between files.

    python3 scripts/check-links.py [--retry-after SECONDS] [file ...]

With no file, every tracked text file is checked; name files to check
untracked ones too.

  URLs        every http(s) URL in any file, comments and scripts included.
              Links into this repository's own main branch are checked against
              the tree, without the network. A YouTube video is looked up
              through oEmbed, because the page of a missing video still loads.
              An anchor has to exist in the page (not on github.com, which
              builds its anchors in the browser).
  file links  Markdown links, and href/src in HTML: the file has to exist, and
              the heading or id a "#..." names has to be in it.

Each URL ends up as one of:
  ok          it loads;
  stale       it is gone (404, 410, missing video, file or anchor), or
              still fails (server error, timeout, unknown host) when tried
              again after --retry-after seconds;
  unverified  the site refuses automated requests (401, 403, 429 ...). Listed,
              but not counted as stale: only a person can tell.
URLs that are not links (built from variables, local servers, NOT_LINKS) are
skipped and listed with the reason.

Exit status: 0 = no stale link, 1 = stale links (report on stdout), 2 =
tooling error, including no link found or no outward URL reachable at all.
Run weekly by .github/workflows/link-check.yml, which opens an issue on 1.
"""
import argparse
import concurrent.futures
import html.parser
import http.client
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = "scripts/check-links.py"     # not checked: it names URLs to match them
OWN_REPO = "https://github.com/baentsch/hybrid-provider"
OWN_FILE = re.compile(re.escape(OWN_REPO) + r"/(?:blob|tree)/main/([^?#]+)")
# A link to one YouTube video, in any form; group 1 is the video's ID. The two
# names under /embed/ are players for a playlist and for a channel.
YOUTUBE = re.compile(
    r"https?://(?:(?:www\.|m\.)?youtube(?:-nocookie)?\.com/"
    r"(?:watch\?(?:[^#]*[&;])?v=|(?:embed|shorts|live)/)|youtu\.be/)"
    r"(?!videoseries|live_stream)([\w-]+)")
# oEmbed knows a video by its watch page only: /embed/ URLs always get a 404.
OEMBED = ("https://www.youtube.com/oembed?format=json&url="
          "https://www.youtube.com/watch?v%3D")
NO_VIDEO = {400, 404}           # malformed ID, no such video
USER_AGENT = "Mozilla/5.0 (compatible; link-check)"
TIMEOUT = 30                    # seconds per request
RETRY_AFTER = 60                # default pause before the second try
MAX_PAGE = 8 * 1024 * 1024      # bytes read to look for an anchor
HOSTS_AT_ONCE = 8               # one request at a time per host

GONE = {404, 410}
REFUSED = {401, 403, 405, 406, 429, 451}

# URLs in the tree that are no links, each with the reason.
NOT_LINKS = {
    "https://raw.githubusercontent.com/": "prefix a script completes",
    "https://raw.githubusercontent.com/lamps-wg/draft-composite-kem/":
        "prefix a script completes",
    "https://raw.githubusercontent.com/ligefeiBouncycastle/":
        "prefix a script completes",
}
LOCAL_HOST = re.compile(r"localhost|127\.|\[?::1|(.*\.)?example(\.\w+)?$")

URL = re.compile(r"https?://[\w\[$%{<][^\s<>\"'`\\^{}|]*")
# A variable or placeholder in the URL, or right after it.
TEMPLATE = re.compile(r"\$|%[sd(]|\*|\.\.\.")
FENCE = re.compile(r"^ {0,3}(```|~~~).*?^ {0,3}\1", re.M | re.S)
MD_LINK = re.compile(r"\]\(\s*<?([^\s)>]+)>?(?:\s+\"[^\"]*\")?\s*\)"
                     r"|^ {0,3}\[[^\]]+\]:\s*(\S+)", re.M)
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", re.M)


def tracked():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], check=True,
                         capture_output=True).stdout.decode()
    return [p for p in out.split("\0") if p]


def read(path):
    """The file's text, or None if it is binary or no regular file."""
    full = os.path.join(ROOT, path)
    if not os.path.isfile(full):
        return None
    with open(full, "rb") as f:
        data = f.read()
    return None if b"\0" in data else data.decode("utf-8", "replace")


def blank(match):
    """Drop the text but keep its lines, so that line numbers stay right."""
    return "\n" * match.group().count("\n")


class Page(html.parser.HTMLParser):
    """The links and the anchors of an HTML page."""
    def __init__(self, text):
        super().__init__()
        self.links, self.anchors = [], set()
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and name in ("href", "src"):
                self.links.append((value, self.getpos()[0]))
            elif value and (name == "id" or (tag, name) == ("a", "name")):
                self.anchors.add(value)


def urls(text, is_html):
    """(URL, line, is it a template) of each http(s) URL in the text."""
    for m in URL.finditer(text):
        url, after = m.group(), text[m.end():m.end() + 2]
        cut = after[:1] == "{" or (not is_html
                                   and re.match(r"<\w", after) is not None)
        if not cut:
            url = url.rstrip(".,;:!*")
            while url.endswith((")", "]")) and (
                    url.count("(") < url.count(")")
                    or url.count("[") < url.count("]")):
                url = url[:-1].rstrip(".,;:!*")
        # "[text](url)" and "(url), more": the URL ends at the unopened ")"
        depth = 0
        for i, c in enumerate(url):
            depth += (c == "(") - (c == ")")
            if depth < 0:
                url = url[:i]
                break
        yield (url, text.count("\n", 0, m.start()) + 1,
               cut or TEMPLATE.search(url) is not None)


def file_links(path, text):
    """(target, line) of each link from a Markdown or HTML file to a file."""
    if path.endswith(".html"):
        links = Page(text).links
    elif path.endswith(".md"):
        prose = re.sub(r"`[^`\n]*`", "", FENCE.sub(blank, text))
        links = [(m.group(1) or m.group(2),
                  prose.count("\n", 0, m.start()) + 1)
                 for m in MD_LINK.finditer(prose)]
    else:
        links = []
    return [(t, n) for t, n in links
            if not re.match(r"[a-zA-Z][\w+.-]*:|//", t)]


def md_anchors(text):
    """The anchors GitHub gives a Markdown file's headings, plus explicit ids."""
    anchors, seen = set(Page(text).anchors), {}
    for m in HEADING.finditer(FENCE.sub(blank, text)):
        title = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", m.group(1))
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        anchors.add("%s-%d" % (slug, n) if n else slug)
    return anchors


def check_file(path, anchor):
    """Why a link to a file of this repository is stale, or None."""
    full = os.path.normpath(os.path.join(ROOT, path))
    if os.path.commonpath([ROOT, full]) != ROOT:
        return "points outside the repository"
    if not os.path.exists(full):
        return "no such file"
    text = read(path) if anchor else None
    if text is None:
        return None
    if path.endswith(".md"):
        known = md_anchors(text)
    elif path.endswith(".html"):
        known = Page(text).anchors | {"top"}
    else:
        return None             # a line reference into source code
    return None if anchor in known else "no heading or id #%s" % anchor


class Redirects(urllib.request.HTTPRedirectHandler):
    def http_error_308(self, req, fp, code, msg, headers):
        # Python before 3.11 doesn't follow a 308
        return self.http_error_302(req, fp, 301, msg, headers)


OPENER = urllib.request.build_opener(Redirects)


def fetch(url):
    """("ok" | "stale" | "unverified" | "retry", reason)"""
    page, _, anchor = url.partition("#")
    video = YOUTUBE.match(page)
    if video:
        page = OEMBED + video.group(1)
    req = urllib.request.Request(page, headers={"User-Agent": USER_AGENT})
    try:
        with OPENER.open(req, timeout=TIMEOUT) as f:
            was, now = (urllib.parse.urlsplit(u) for u in (page, f.geturl()))
            if was.path.strip("/") and not now.path.strip("/"):
                return "stale", "redirects to the home page %s" % f.geturl()
            if (anchor and was.hostname != "github.com"
                    and f.headers.get_content_type() == "text/html"):
                text = f.read(MAX_PAGE).decode("utf-8", "replace")
                if urllib.parse.unquote(anchor) not in Page(text).anchors:
                    return "stale", "the page has no anchor #%s" % anchor
            return "ok", ""
    except urllib.error.HTTPError as e:
        if video and e.code in NO_VIDEO:
            return "stale", "no such video"
        if e.code in GONE:
            return "stale", "HTTP %d" % e.code
        if e.code == 429 or e.code >= 500:
            return "retry", "HTTP %d" % e.code
        if e.code in REFUSED:
            return "unverified", "HTTP %d" % e.code
        return "stale", "HTTP %d" % e.code
    except (OSError, ValueError, http.client.HTTPException) as e:
        return "retry", str(getattr(e, "reason", e)) or type(e).__name__


def fetch_all(todo):
    """{url: result}, hosts in parallel, one request at a time per host."""
    hosts = {}
    for url in sorted(todo):
        hosts.setdefault(urllib.parse.urlsplit(url).hostname, []).append(url)
    with concurrent.futures.ThreadPoolExecutor(HOSTS_AT_ONCE) as pool:
        done = pool.map(lambda us: [(u, fetch(u)) for u in us], hosts.values())
        return {u: r for host in done for u, r in host}


def check_urls(todo, retry_after):
    results = fetch_all(todo)
    again = [u for u, (state, _) in results.items() if state == "retry"]
    if again:
        print("trying %d URL(s) again in %d s" % (len(again), retry_after),
              file=sys.stderr)
        time.sleep(retry_after)
        for url, (state, why) in fetch_all(again).items():
            if state == "retry":
                state = "unverified" if why == "HTTP 429" else "stale"
                why += ", twice"
            results[url] = (state, why)
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--retry-after", type=int, default=RETRY_AFTER,
                    metavar="SECONDS")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args()
    paths = ([os.path.relpath(os.path.abspath(f), ROOT) for f in args.files]
             or [p for p in tracked() if p != SELF])

    where, skipped, results, outward = {}, {}, {}, set()
    for path in paths:
        text = read(path)
        if text is None:
            if args.files:
                print("error: cannot read %s" % path, file=sys.stderr)
                return 2
            continue
        for target, line in file_links(path, text):
            name, _, anchor = target.partition("#")
            name = urllib.parse.unquote(name.partition("?")[0])
            base = "" if name.startswith("/") else os.path.dirname(path)
            dest = (os.path.normpath(os.path.join(base, name.lstrip("/")))
                    if name else path)
            key = "%s -> %s" % (path, target)
            where.setdefault(key, []).append("%s:%d" % (path, line))
            why = check_file(dest, anchor)
            results[key] = ("stale", why) if why else ("ok", "")
        for url, line, template in urls(text, path.endswith(".html")):
            where.setdefault(url, []).append("%s:%d" % (path, line))
            host = re.sub(r"^https?://|[/:?#].*", "", url)
            own = OWN_FILE.match(url)
            anchor = url.partition("#")[2]
            if url in NOT_LINKS:
                skipped[url] = NOT_LINKS[url]
            elif LOCAL_HOST.match(host):
                skipped[url] = "local or example host"
            elif template:
                skipped[url] = "built from a variable"
            elif own or url.startswith(OWN_REPO + "#"):
                why = check_file(own.group(1) if own else "README.md", anchor)
                results[url] = ("stale", why) if why else ("ok", "")
            else:
                outward.add(url)

    if not results and not outward:
        print("error: no link found", file=sys.stderr)
        return 2
    fetched = check_urls(outward, args.retry_after)
    if outward and not any(s == "ok" for s, _ in fetched.values()):
        for url, (_, why) in sorted(fetched.items()):
            print("%s: %s" % (url, why), file=sys.stderr)
        print("error: no outward URL could be loaded; no network?",
              file=sys.stderr)
        return 2
    results.update(fetched)
    if not args.files:
        for url in sorted(set(NOT_LINKS) - set(where)):
            results[url] = ("stale", "listed in NOT_LINKS, but not in the tree")
            where[url] = [SELF]

    count = {s: sorted(k for k, r in results.items() if r[0] == s)
             for s in ("ok", "stale", "unverified")}
    print("== links: %d ok, %d stale, %d unverified, %d skipped"
          % (len(count["ok"]), len(count["stale"]), len(count["unverified"]),
             len(skipped)))
    for state in ("stale", "unverified"):
        for key in count[state]:
            print("%s: %s (%s)" % (state, key, results[key][1]))
            for place in sorted(set(where[key])):
                print("    %s" % place)
    for url in sorted(skipped):
        print("skipped: %s (%s)" % (url, skipped[url]))
    return 1 if count["stale"] else 0


if __name__ == "__main__":
    sys.exit(main())
