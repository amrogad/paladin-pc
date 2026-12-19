#!/usr/bin/env python
"""Writes assets/torrent-sites.txt: the torrent sites that also carry porn, and torrent search engines.

Usage: python scripts/torrent-list.py <Jackett's src/Jackett.Common/Definitions folder>

What goes in:
- every site Jackett's definitions give an adult (XXX) category,
- Jackett sites without one that still index everything (general trackers, DHT search engines),
- search engines and general sites Jackett has no definition for,
- name patterns that catch the mirrors and proxies of the big ones.
Sites for one kind of content (YTS, EZTV, nyaa, FitGirl, DODI, archive.org) stay out.
"""

import datetime
import glob
import os
import re
import sys
import urllib.parse

import yaml

GENERAL = {
    "limetorrents", "torrentdownloads", "torrentkitty", "btdirectory", "damagnet", "filemood", "magnetdownload",
    "52bt", "magnetcat", "megapeer", "noname-club", "rutor", "torrent9", "torrentby", "ehentai",
}

EXTRA = """
apibay.org thepiratebay.org thepiratebay.zone thepiratebay10.org thepiratebay0.org tpb.party piratebay.live
pirateproxy.live 1337x.to 1337x.st 1337x.ws 1337x.eu 1337x.se 1337x.is 1337x.gd x1337x.ws x1337x.eu x1337x.se
x1337x.cc 1337xx.to 1377x.to torrentgalaxy.to torrentgalaxy.mx torrentgalaxy.one torrentgalaxy.info tgx.rs tgx.sb
limetorrents.lol limetorrents.info kickasstorrents.to kickasstorrent.cr katcr.to kat.am rutracker.org rutracker.net
rarbg.to rargb.to therarbg.com therarbg.to torlock.com torlock.cc zooqle.com glodls.to gtso.cc magnetdl.com
magnetdl.org torrentfunk.com yourbittorrent.com yourbittorrent2.com torrentkitty.tv skytorrents.lol extratorrent.st
torrentdownloads.pro torrentdownload.info torrentproject2.com torrentproject.cc solidtorrents.to solidtorrents.eu
solidtorrents.net bitsearch.to bitsearch.eu btdig.com btdigg.org torrentz2.nz torrentz2.eu idope.se btsow.com
knaben.eu knaben.org knaben.xyz snowfl.com bt4g.org bt4gprx.com btdb.eu btdb.to isohunt.to isohunt.nz demonoid.is
sukebei.nyaa.si pornolab.net empornium.is nnmclub.to nnm-club.me torrent9.fm iptorrents.com torrentday.com ext.to
uindex.org torrents-csv.com torrents-csv.ml torrent-paradise.ml torrentquest.com bitlordsearch.com seedpeer.me
rutor.info rutor.is ncore.pro ncore.cc
""".split()

# Brand names whose mirrors and proxies keep moving. Each was checked against the top million sites so it
# doesn't sit inside ordinary names (a bare "btdig" caught a phone shop, "snowfl" caught Snowflake).
PATTERNS = [
    "1337x", "piratebay", "pirateproxy", "apibay", "torrentgalaxy", "limetorrent", "kickasstorrent", "rarbg", r"(^|\.)btdigg?\.",
    "bitsearch", "solidtorrent", "torrentz2", "magnetdl", "rutracker", "nnm-?club", "bt4g", "torlock", "glodls",
    "yourbittorrent", "torrentfunk", "sukebei", "torrentkitty", "btsow", "isohunt", "extratorrent",
]

KEEP = [
    "yts.mx", "yts.pw", "eztvx.to", "eztv.re", "nyaa.si", "fitgirl-repacks.site", "dodi-repacks.site", "archive.org",
    "academictorrents.com", "acg.rip", "animetosho.xyz", "animetosho.org", "bakabt.me", "lostfilm.tv", "redacted.ch",
    "github.com", "store.steampowered.com",
]


def jackett_hosts(folder):
    hosts = set()
    for path in sorted(glob.glob(os.path.join(folder, "*.yml"))):
        d = yaml.safe_load(open(path, encoding="utf-8"))
        caps = d.get("caps") or {}
        cats = [str(m.get("cat", "")) for m in caps.get("categorymappings") or []]
        cats += [str(v) for v in (caps.get("categories") or {}).values()]
        if not any(c.startswith("XXX") for c in cats) and d.get("id") not in GENERAL:
            continue
        for link in (d.get("links") or []) + (d.get("legacylinks") or []):
            host = urllib.parse.urlsplit(str(link).strip()).hostname
            if host:
                hosts.add(host.lower().removeprefix("www."))
    return hosts


def is_hostname(h):
    return "." in h and not re.fullmatch(r"[0-9.]+", h) and re.fullmatch(r"[a-z0-9.-]+", h) and h != "localhost"


def main():
    hosts = {h for h in jackett_hosts(sys.argv[1]) | set(EXTRA) if is_hostname(h)}
    for keep in KEEP:
        hit = [h for h in hosts if keep == h or keep.endswith("." + h)]
        hit += [p for p in PATTERNS if re.search(p, keep)]
        if hit:
            sys.exit(f"{keep} would be blocked by {hit}")
    # A name already covered by a pattern or by a parent name doesn't need its own line.
    covered = lambda h: any(re.search(p, h) for p in PATTERNS) or any(h.endswith("." + o) for o in hosts)
    lines = sorted(f"||{h}^" for h in hosts if not covered(h))
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "torrent-sites.txt")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("! Title: Paladin torrent sites\n")
        f.write("! Torrent sites that also carry porn, and torrent search engines. Made by scripts/torrent-list.py\n")
        f.write("! from Jackett's site definitions (every site with an adult category) and a hand list.\n")
        f.write("! Sites for one kind of content (YTS, EZTV, nyaa, FitGirl, DODI, archive.org) stay open.\n")
        f.write(f"! Updated: {datetime.date.today()}\n")
        f.writelines(f"/{p}/\n" for p in PATTERNS)
        f.writelines(line + "\n" for line in lines)
    print(f"{len(PATTERNS)} patterns, {len(lines)} names")


if __name__ == "__main__":
    main()
