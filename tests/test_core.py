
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

from hexhunt.core import (csp_unsafe_script, parse_cookie, cpe_matches, Tech,
                          sensitive_signature, dedupe_findings, risk_score, Finding)
def test_csp_style_unsafe_is_not_script_finding():
    assert csp_unsafe_script("default-src 'self'; style-src 'unsafe-inline'") == []
    assert csp_unsafe_script("script-src 'self' 'unsafe-inline'") == ["'unsafe-inline'"]
    assert csp_unsafe_script("default-src 'unsafe-eval'") == ["'unsafe-eval'"]
def test_cookie_flag_word_in_value_does_not_count():
    name, val, attrs = parse_cookie("session=secure-httponly-samesite; Path=/")
    assert name == "session" and attrs == {"path"}
    name, val, attrs = parse_cookie("session=abc; Secure; HttpOnly; SameSite=Lax")
    assert attrs == {"secure", "httponly", "samesite"}
def test_fingerprint_ignores_article_mentions():
    p = PageParser()
    tech = fingerprint(Response("https://x", 200, {}, "<p>WordPress and Laravel and React tutorial</p>", 0), p)
    assert tech == []
def test_fingerprint_cloudflare_needs_header():
    p = PageParser()
    assert fingerprint(Response("https://x", 200, {}, "cloudflare is great", 0), p) == []
    tech = fingerprint(Response("https://x", 200, {"cf-ray": "abc"}, "", 0), p)
    assert [t.name for t in tech] == ["Cloudflare"]
def test_cpe_match_requires_version_in_range():
    cve = {"configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": True,
        "criteria": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "6.0", "versionEndExcluding": "6.5.2"}]}]}]}
    assert cpe_matches(Tech("WordPress", "6.5"), cve)
    assert not cpe_matches(Tech("WordPress", "6.6"), cve)
    assert not cpe_matches(Tech("WordPress", ""), cve)
    assert not cpe_matches(Tech("Drupal", "6.5"), cve)
def test_sensitive_signature():
    assert sensitive_signature("/.git/HEAD", "ref: refs/heads/main")
    assert sensitive_signature("/.env", "DB_HOST=localhost\nAPP_KEY=x")
    assert sensitive_signature("/.env", "<html>single page app</html>") == ""
    assert sensitive_signature("/phpinfo.php", "<html>not found</html>") == ""
def test_score_weights_confidence_and_dedupes():
    low = Finding("A", "a", "high", "c", "e", "r", "u", confidence="low")
    high = Finding("B", "b", "high", "c", "e", "r", "u", confidence="high")
    assert risk_score([low]) > risk_score([high])
    assert len(dedupe_findings([high, high])) == 1
