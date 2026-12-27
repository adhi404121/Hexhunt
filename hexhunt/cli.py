
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .core import hunt, markdown_report, html_report, live_cve_feed, feed_markdown, render_subdomain_map, screenshot_report
from . import __version__
BANNER=r"""
 _   _           _   _             _
| | | | _____  _| | | |_   _ _ __ | |_
| |_| |/ _ \ \/ / |_| | | | | '_ \| __|
|  _  |  __/>  <|  _  | |_| | | | | |_
|_| |_|\___/_/\_\_| |_|\__,_|_| |_|\__|
Authorized web hunting. Safe checks. CVE intelligence.
"""
def build_parser():
    p=argparse.ArgumentParser(prog="hexhunt",description="Authorized terminal web security hunting tool")
    p.add_argument("url",nargs="?",help="Target URL, for example https://example.com")
    p.add_argument("--deep",action="store_true",help="Enable sensitive path status checks, common ports and subdomains")
    p.add_argument("--ports",action="store_true",help="Scan a small set of common TCP ports")
    p.add_argument("--subdomains",action="store_true",help="Find subdomains from certificate transparency")
    p.add_argument("--no-cve",action="store_true",help="Skip NVD, CISA KEV and EPSS intelligence")
    p.add_argument("--timeout",type=float,default=10)
    p.add_argument("--threads",type=int,default=12)
    p.add_argument("--json",dest="json_out",help="Write JSON report to this path")
    p.add_argument("--md",dest="md_out",help="Write Markdown report to this path")
    p.add_argument("--html",dest="html_out",help="Write HTML report to this path")
    p.add_argument("--feed",action="store_true",help="Live CVE feed from NVD with KEV and EPSS. Works alone or after a hunt")
    p.add_argument("--feed-days",type=int,default=2,help="Feed window in days, default 2")
    p.add_argument("--feed-limit",type=int,default=20,help="Max feed entries, default 20")
    p.add_argument("--keyword",default="",help="Feed keyword, for example wordpress")
    p.add_argument("--subdomain-map",action="store_true",help="Map subdomains as a tree with resolved addresses")
    p.add_argument("--screenshot",dest="screenshot_out",help="Save a shareable screenshot report card, PNG or SVG")
    p.add_argument("--quiet",action="store_true")
    p.add_argument("--version",action="version",version=f"HexHunt {__version__}")
    return p
def main(argv=None):
    a=build_parser().parse_args(argv)
    if a.feed and not a.url:
        if not a.quiet: print(BANNER)
        feed=live_cve_feed(days=a.feed_days,limit=a.feed_limit,keyword=a.keyword,timeout=max(a.timeout,15))
        print(feed_markdown(feed))
        for path,content in [(a.json_out,json.dumps(feed,indent=2)),(a.md_out,feed_markdown(feed))]:
            if path: Path(path).write_text(content,encoding="utf-8"); print(f"Saved {path}")
        return 0
    if not a.url:
        print(BANNER); print("Usage: hexhunt https://your-site.example"); print("       hexhunt --feed --keyword wordpress"); return 2
    if not a.quiet: print(BANNER)
    r=hunt(a.url,deep=a.deep,timeout=a.timeout,threads=a.threads,cve=not a.no_cve,ports=a.ports,subdomains=a.subdomains,subdomain_map_flag=a.subdomain_map)
    print(f"Target : {r['target']}")
    print(f"Status : {r['http'].get('status')}  Final: {r['http'].get('final_url')}")
    print(f"Score  : {r['score']}/100")
    print("Tech   : "+", ".join((t['name']+" "+t['version']).strip() for t in r['technologies']) or "Tech   : none detected")
    print(f"Surface: {len(r['endpoints'])} endpoints, {len(r['parameters'])} parameters, {len(r['forms'])} forms, {len(r['subdomains'])} subdomains")
    if r['open_ports']: print("Ports  : "+", ".join(str(x['port'])+"/"+x['service'] for x in r['open_ports']))
    print("\nFindings")
    for f in r['findings']:
        tags=[]
        if f.get('cve'): tags.append(f['cve'])
        if f.get('cvss') is not None: tags.append(f"CVSS {f['cvss']}")
        if f.get('kev'): tags.append("KEV")
        if f.get('epss') is not None: tags.append(f"EPSS {f['epss']:.1%}")
        print(f"[{f['severity'].upper():8}] {f['title']} {' '.join(tags)}")
        print(f"           confidence {f.get('confidence','medium')}, {'verified' if f.get('verified') else 'not verified'}")
        print(f"           {f['evidence']}")
        if f.get('verification'): print(f"           Verified by: {f['verification']}")
        print(f"           Fix: {f['recommendation']}")
    if a.subdomain_map or a.deep:
        print("\nSubdomain map"); print(render_subdomain_map(r.get("subdomain_map") or {}))
    if a.feed:
        kw=a.keyword or " ".join(t["name"] for t in r["technologies"][:2])
        r["live_cve_feed"]=live_cve_feed(days=a.feed_days,limit=a.feed_limit,keyword=kw,timeout=max(a.timeout,15))
        print("\n"+feed_markdown(r["live_cve_feed"]))
    for path,content in [(a.json_out,json.dumps(r,indent=2)),(a.md_out,markdown_report(r)),(a.html_out,html_report(r))]:
        if path: Path(path).write_text(content,encoding="utf-8"); print(f"Saved {path}")
    if a.screenshot_out: print(f"Saved {screenshot_report(r,a.screenshot_out)}")
    return 0
if __name__=="__main__": raise SystemExit(main())
