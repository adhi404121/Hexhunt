
from hexhunt.core import normalize_url, markdown_report, fingerprint, Response, PageParser
import pytest
def test_normalize():
    assert normalize_url("example.com")=="https://example.com/"
def test_bad_url():
    with pytest.raises(ValueError): normalize_url("ftp://example.com")
def test_fingerprint_wordpress():
    p=PageParser(); p.feed('<meta name="generator" content="WordPress 6.5">')
    tech=fingerprint(Response("https://x",200,{},'<link href="/wp-content/a.css">',0),p)
    assert any(t.name=="WordPress" and t.version=="6.5" for t in tech)
def test_markdown():
    r={"target":"https://example.com","score":90,"started_at":"now","technologies":[],"findings":[],"endpoints":[],"parameters":[],"forms":[],"subdomains":[],"open_ports":[]}
    assert "HexHunt report" in markdown_report(r)

from hexhunt.core import build_subdomain_map, render_subdomain_map, feed_markdown, screenshot_report, _nvd_entry
def test_subdomain_map():
    m=build_subdomain_map("example.com",["www.example.com","api.example.com","dev.api.example.com"],resolve=False)
    tree=render_subdomain_map(m)
    assert m["count"]==3 and "www.example.com" in tree and "dev.api.example.com" in tree
def test_feed_markdown_and_entry():
    e=_nvd_entry({"cve":{"id":"CVE-2026-12345","published":"2026-12-27T00:00:00","descriptions":[{"lang":"en","value":"Test flaw"}],
      "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}})
    assert e["cvss"]==9.8 and e["severity"]=="critical"
    md=feed_markdown({"days":2,"source":"NVD","entries":[dict(e,kev=True,epss=0.5)]})
    assert "CVE-2026-12345" in md and "CISA KEV" in md
def test_screenshot_report(tmp_path):
    r={"target":"https://example.com","score":82,"technologies":[],"findings":[],"endpoints":[],"parameters":[],"forms":[],"subdomains":[]}
    out=screenshot_report(r,str(tmp_path/"report.png"))
    data=open(out,"rb").read()
    assert len(data)>500 and (data[:8]==b"\x89PNG\r\n\x1a\n" or b"<svg" in data[:200])
