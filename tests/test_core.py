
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
