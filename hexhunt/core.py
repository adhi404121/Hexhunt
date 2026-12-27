
from __future__ import annotations
import concurrent.futures, hashlib, html, ipaddress, json, re, socket, ssl, time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

UA="HexHunt/1.0 (+authorized-security-testing)"
SEV_SCORE={"critical":25,"high":15,"medium":8,"low":3,"info":0}
@dataclass
class Finding:
    id:str; title:str; severity:str; category:str; evidence:str; recommendation:str
    url:str=""; cvss:float|None=None; cve:str=""; kev:bool=False; epss:float|None=None; confidence:str="medium"
@dataclass
class Tech:
    name:str; version:str=""; evidence:str=""; confidence:str="medium"
@dataclass
class Response:
    url:str; status:int; headers:dict; body:str; elapsed:float; error:str=""

def normalize_url(raw:str)->str:
    raw=raw.strip()
    if "://" not in raw: raw="https://"+raw
    p=urlparse(raw)
    if p.scheme not in ("http","https") or not p.hostname: raise ValueError("URL must be http or https with a hostname")
    return urlunparse((p.scheme,p.netloc,p.path or "/",p.params,p.query,""))

def fetch(url:str,timeout:float=10,method:str="GET",headers:dict|None=None,max_bytes:int=2_000_000)->Response:
    h={"User-Agent":UA,"Accept":"text/html,application/xhtml+xml,application/json,*/*;q=0.8"}
    if headers: h.update(headers)
    req=Request(url,headers=h,method=method); start=time.time()
    try:
        with urlopen(req,timeout=timeout) as r:
            body=r.read(max_bytes).decode("utf-8","replace") if method!="HEAD" else ""
            return Response(r.geturl(),r.status,{k.lower():v for k,v in r.headers.items()},body,time.time()-start)
    except HTTPError as e:
        try: body=e.read(200_000).decode("utf-8","replace")
        except Exception: body=""
        return Response(e.geturl() or url,e.code,{k.lower():v for k,v in e.headers.items()},body,time.time()-start)
    except Exception as e:
        return Response(url,0,{}, "",time.time()-start,f"{type(e).__name__}: {e}")

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=[]; self.scripts=[]; self.forms=[]; self.metas={}; self._form=None
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="a" and a.get("href"): self.links.append(a["href"])
        if tag=="script" and a.get("src"): self.scripts.append(a["src"])
        if tag=="meta":
            k=(a.get("name") or a.get("property") or "").lower()
            if k: self.metas[k]=a.get("content","")
        if tag=="form": self._form={"action":a.get("action",""),"method":a.get("method","get").lower(),"inputs":[]}; self.forms.append(self._form)
        if tag=="input" and self._form is not None: self._form["inputs"].append({"name":a.get("name",""),"type":a.get("type","text")})

TECH_RULES=[
 ("WordPress",r"wp-content|wp-includes|WordPress\s*([0-9.]+)?"),
 ("Drupal",r"Drupal\s*([0-9.]+)?|/sites/default/files"),
 ("Joomla",r"Joomla!?\s*([0-9.]+)?|/media/jui/"),
 ("Laravel",r"laravel_session|Laravel"),
 ("Django",r"csrftoken|Django"),
 ("React",r"react(?:\.production)?(?:\.min)?\.js|data-reactroot|__NEXT_DATA__"),
 ("Next.js",r"__NEXT_DATA__|/_next/static/"),
 ("Vue.js",r"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]"),
 ("Angular",r"ng-version=[\"']([0-9.]+)|angular(?:\.min)?\.js"),
 ("jQuery",r"jquery[-/]?([0-9]+\.[0-9]+\.[0-9]+)?(?:\.min)?\.js"),
 ("Bootstrap",r"bootstrap[-/]?([0-9]+\.[0-9]+\.[0-9]+)?(?:\.min)?\.(?:css|js)"),
 ("Shopify",r"cdn\.shopify\.com|Shopify\.theme"),
 ("Cloudflare",r"cloudflare|cf-ray"),
]
HEADER_CHECKS={
 "strict-transport-security":("medium","HSTS missing","Enable Strict-Transport-Security with a long max-age after HTTPS is fully ready."),
 "content-security-policy":("medium","Content Security Policy missing","Add a restrictive CSP and test it in report-only mode first."),
 "x-content-type-options":("low","X-Content-Type-Options missing","Set X-Content-Type-Options: nosniff."),
 "x-frame-options":("low","Clickjacking protection missing","Set X-Frame-Options or CSP frame-ancestors."),
 "referrer-policy":("low","Referrer-Policy missing","Set a privacy preserving Referrer-Policy."),
 "permissions-policy":("info","Permissions-Policy missing","Disable browser features the site does not need."),
}
SENSITIVE_PATHS=["/.git/HEAD","/.env","/.svn/entries","/backup.zip","/db.sql","/phpinfo.php","/server-status","/.DS_Store","/wp-config.php.bak","/config.php.bak"]
COMMON_PATHS=["/robots.txt","/sitemap.xml","/.well-known/security.txt","/security.txt","/favicon.ico","/admin","/login","/api","/api/docs","/swagger","/openapi.json","/.well-known/openid-configuration"]
PORTS={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP-alt",8443:"HTTPS-alt",27017:"MongoDB"}

def dns_info(host:str):
    out={"host":host,"addresses":[],"reverse":""}
    try:
        infos=socket.getaddrinfo(host,None,proto=socket.IPPROTO_TCP)
        out["addresses"]=sorted({x[4][0] for x in infos})
    except Exception as e: out["error"]=str(e)
    return out

def tls_info(host:str,port:int=443,timeout:float=8):
    ctx=ssl.create_default_context()
    try:
        with socket.create_connection((host,port),timeout=timeout) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as ss:
                cert=ss.getpeercert(); return {"protocol":ss.version(),"cipher":ss.cipher()[0] if ss.cipher() else "","issuer":str(cert.get("issuer","")),"subject":str(cert.get("subject","")),"not_after":cert.get("notAfter",""),"san":[v for k,v in cert.get("subjectAltName",[]) if k=="DNS"][:30]}
    except Exception as e: return {"error":f"{type(e).__name__}: {e}"}

def scan_ports(host:str,timeout:float=0.7,workers:int=30):
    def check(item):
        port,name=item
        try:
            with socket.create_connection((host,port),timeout=timeout): return {"port":port,"service":name,"state":"open"}
        except Exception: return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        return [x for x in ex.map(check,PORTS.items()) if x]

def crtsh_subdomains(host:str,timeout:float=12):
    r=fetch(f"https://crt.sh/?q=%25.{host}&output=json",timeout=timeout)
    if r.status!=200: return []
    try: data=json.loads(r.body)
    except Exception: return []
    names=set()
    for row in data:
        for n in str(row.get("name_value","")).splitlines():
            n=n.strip().lower().removeprefix("*.")
            if n.endswith(host): names.add(n)
    return sorted(names)[:200]

def fingerprint(resp:Response,parser:PageParser):
    techs=[]; hay=resp.body+"\n"+json.dumps(resp.headers)+"\n"+"\n".join(parser.scripts)
    server=resp.headers.get("server",""); powered=resp.headers.get("x-powered-by","")
    for raw in (server,powered):
        if raw:
            m=re.match(r"([A-Za-z][A-Za-z0-9 ._-]*?)(?:/([0-9][0-9A-Za-z.-]*))?(?:\s|\(|$)",raw)
            if m: techs.append(Tech(m.group(1).strip(),m.group(2) or "",raw,"high"))
    gen=parser.metas.get("generator","")
    if gen:
        m=re.match(r"(.+?)(?:\s+([0-9][0-9.]*))?$",gen); techs.append(Tech(m.group(1),m.group(2) or "",gen,"high"))
    for name,pat in TECH_RULES:
        m=re.search(pat,hay,re.I)
        if m:
            ver=""
            if m.groups(): ver=next((g for g in m.groups() if g), "") or ""
            if not any(t.name.lower()==name.lower() for t in techs): techs.append(Tech(name,ver,m.group(0)[:120],"medium"))
    return techs

def cve_intel(techs:list[Tech],timeout:float=15,limit:int=8):
    """Match detected tech to NVD, then enrich with CISA KEV and FIRST EPSS. Read only intelligence."""
    findings=[]; kev={}
    r=fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",timeout=timeout,max_bytes=8_000_000)
    if r.status==200:
        try:
            for v in json.loads(r.body).get("vulnerabilities",[]): kev[v.get("cveID","")]=v
        except Exception: pass
    seen=set()
    for tech in techs[:6]:
        query=(tech.name+" "+tech.version).strip()
        if len(query)<3: continue
        url="https://services.nvd.nist.gov/rest/json/cves/2.0?"+urlencode({"keywordSearch":query,"resultsPerPage":20})
        rr=fetch(url,timeout=timeout)
        if rr.status!=200: continue
        try: vulns=json.loads(rr.body).get("vulnerabilities",[])
        except Exception: continue
        for item in vulns:
            c=item.get("cve",{}); cid=c.get("id","")
            if not cid or cid in seen: continue
            metrics=c.get("metrics",{}); cvss=None; sev="medium"
            for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                arr=metrics.get(key) or []
                if arr:
                    d=arr[0].get("cvssData",{}); cvss=d.get("baseScore"); sev=str(d.get("baseSeverity") or arr[0].get("baseSeverity") or "medium").lower(); break
            if cvss is not None and cvss<7 and cid not in kev: continue
            desc=""
            for d in c.get("descriptions",[]):
                if d.get("lang")=="en": desc=d.get("value",""); break
            seen.add(cid)
            findings.append(Finding("CVE-MATCH",f"Possible {cid} affecting {query}",sev if sev in SEV_SCORE else "medium","CVE intelligence",desc[:350],"Confirm the exact installed version and vendor advisory before reporting. Patch or upgrade if affected.",f"https://nvd.nist.gov/vuln/detail/{cid}",cvss,cid,cid in kev,None,"low"))
            if len(findings)>=limit: break
        if len(findings)>=limit: break
    if findings:
        ids=",".join(f.cve for f in findings)
        er=fetch("https://api.first.org/data/v1/epss?"+urlencode({"cve":ids}),timeout=timeout)
        if er.status==200:
            try:
                scores={x["cve"]:float(x["epss"]) for x in json.loads(er.body).get("data",[])}
                for f in findings: f.epss=scores.get(f.cve)
            except Exception: pass
    findings.sort(key=lambda f:(f.kev,f.cvss or 0,f.epss or 0),reverse=True)
    return findings

def hunt(raw_url:str,deep:bool=False,timeout:float=10,threads:int=12,cve:bool=True,ports:bool=False,subdomains:bool=False,subdomain_map_flag:bool=False):
    url=normalize_url(raw_url); p=urlparse(url); host=p.hostname or ""
    result={"target":url,"host":host,"started_at":datetime.now(timezone.utc).isoformat(),"dns":dns_info(host),"tls":{},"http":{},"technologies":[],"open_ports":[],"subdomains":[],"subdomain_map":{},"endpoints":[],"parameters":[],"forms":[],"findings":[],"score":100}
    findings=[]
    if p.scheme=="https": result["tls"]=tls_info(host,p.port or 443,timeout)
    resp=fetch(url,timeout=timeout)
    result["http"]={"final_url":resp.url,"status":resp.status,"headers":resp.headers,"elapsed":round(resp.elapsed,3),"error":resp.error,"body_sha256":hashlib.sha256(resp.body.encode()).hexdigest(),"body_bytes":len(resp.body.encode())}
    if resp.status==0:
        findings.append(Finding("HTTP-UNREACHABLE","Target could not be reached","info","Availability",resp.error,"Check URL, DNS, firewall and scope.",url))
        result["findings"]=[asdict(x) for x in findings]; result["score"]=100; return result
    parser=PageParser()
    try: parser.feed(resp.body)
    except Exception: pass
    techs=fingerprint(resp,parser); result["technologies"]=[asdict(x) for x in techs]
    # headers
    for h,(sev,title,rec) in HEADER_CHECKS.items():
        if h not in resp.headers: findings.append(Finding("HDR-"+h.upper(),title,sev,"Security headers",f"{h} header not present",rec,resp.url))
    if p.scheme=="http": findings.append(Finding("HTTP-PLAINTEXT","Site served over HTTP","medium","Transport",url,"Redirect all traffic to HTTPS and enable HSTS.",url))
    csp=resp.headers.get("content-security-policy","")
    if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp): findings.append(Finding("CSP-WEAK","CSP allows unsafe script execution","medium","Security headers",csp[:300],"Remove unsafe-inline and unsafe-eval where possible.",resp.url))
    if resp.headers.get("access-control-allow-origin")=="*" and resp.headers.get("access-control-allow-credentials","").lower()=="true":
        findings.append(Finding("CORS-CREDENTIALS","Wildcard CORS with credentials","high","CORS","ACAO * with credentials true","Reflect only trusted origins when credentials are allowed.",resp.url))
    # cookies from raw repeated headers are collapsed by urllib; still useful
    cookie=resp.headers.get("set-cookie","")
    if cookie:
        low=cookie.lower()
        for flag,sev in [("secure","medium"),("httponly","low"),("samesite","low")]:
            if flag not in low: findings.append(Finding("COOKIE-"+flag.upper(),f"Cookie missing {flag} flag",sev,"Cookies",cookie[:220],f"Set {flag} on session cookies.",resp.url))
    # disclosure
    for h in ("server","x-powered-by","x-aspnet-version"):
        if resp.headers.get(h): findings.append(Finding("DISCLOSURE-"+h.upper(),"Technology version disclosure","info","Fingerprint",f"{h}: {resp.headers[h]}","Remove version details where practical.",resp.url))
    # endpoints and params
    endpoints=set(); params=set()
    for link in parser.links+parser.scripts:
        u=urljoin(resp.url,link); q=urlparse(u)
        if q.hostname==host:
            endpoints.add(urlunparse((q.scheme,q.netloc,q.path,"","","")))
            for k,v in parse_qsl(q.query): params.add(k)
    for k,v in parse_qsl(p.query): params.add(k)
    result["endpoints"]=sorted(endpoints)[:300]; result["parameters"]=sorted(params)
    result["forms"]=[{"action":urljoin(resp.url,f["action"] or resp.url),"method":f["method"],"inputs":f["inputs"]} for f in parser.forms]
    for f in result["forms"]:
        names=[i["name"].lower() for i in f["inputs"]]
        if f["method"]=="post" and not any("csrf" in n or "token" in n for n in names):
            findings.append(Finding("FORM-CSRF-HINT","POST form without obvious CSRF token","low","Forms",f["action"],"Confirm server side CSRF protection or SameSite session policy.",f["action"],confidence="low"))
        if any(i["type"]=="password" for i in f["inputs"]) and urlparse(f["action"]).scheme!="https":
            findings.append(Finding("FORM-PASSWORD-HTTP","Password form submits over HTTP","high","Forms",f["action"],"Submit credentials only over HTTPS.",f["action"]))
    if params:
        findings.append(Finding("ATTACK-SURFACE-PARAMS","Input parameters discovered","info","Attack surface",", ".join(sorted(params)[:40]),"Manually test these parameters inside authorized scope for access control, injection and reflection issues.",resp.url))
    # mixed content
    if p.scheme=="https" and re.search(r"(?:src|href)=[\"']http://",resp.body,re.I):
        findings.append(Finding("MIXED-CONTENT","Mixed content references found","low","Transport","HTTP resources referenced from HTTPS page","Load all subresources over HTTPS.",resp.url))
    # safe canary reflection check on existing query params only
    canary="hexhunt7f3a9"
    for k,v in parse_qsl(p.query)[:10]:
        q=dict(parse_qsl(p.query)); q[k]=canary; test=urlunparse((p.scheme,p.netloc,p.path,"",urlencode(q),""))
        rr=fetch(test,timeout=timeout)
        if canary in rr.body:
            findings.append(Finding("REFLECTION-CANARY","Parameter value reflected in response","info","Input handling",f"Parameter {k} reflected a benign canary","Manually verify output encoding in context. This is not proof of XSS.",test,confidence="medium"))
    # paths, HEAD first, status only for sensitive files, never store sensitive body
    paths=COMMON_PATHS+(SENSITIVE_PATHS if deep else [])
    def probe(path):
        u=urljoin(resp.url,path); rr=fetch(u,timeout=timeout,method="HEAD")
        if rr.status in (405,501): rr=fetch(u,timeout=timeout,method="GET",max_bytes=50_000)
        return path,u,rr
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for path,u,rr in ex.map(probe,paths):
            if path in SENSITIVE_PATHS and rr.status==200:
                findings.append(Finding("EXPOSED-PATH","Sensitive path appears accessible","high","Exposure",f"{path} returned HTTP 200. Body was not stored.","Remove the file from web root, rotate any exposed secrets, and verify access logs.",u,confidence="medium"))
            elif path in ("/.well-known/security.txt","/security.txt") and rr.status==200:
                findings.append(Finding("SECURITY-TXT","security.txt present","info","Disclosure",u,"Keep disclosure contact current.",u))
            elif path in ("/api/docs","/swagger","/openapi.json") and rr.status==200:
                findings.append(Finding("API-DOCS","API documentation appears public","low","Attack surface",f"{path} returned HTTP 200","Confirm public API docs are intentional and contain no internal endpoints.",u,confidence="medium"))
    # methods
    opt=fetch(resp.url,timeout=timeout,method="OPTIONS")
    allow=opt.headers.get("allow","")
    if allow:
        result["http"]["allow_methods"]=allow
        risky=[m for m in ("PUT","DELETE","TRACE","CONNECT") if m in allow.upper()]
        if risky: findings.append(Finding("HTTP-METHODS","Risky HTTP methods advertised","low","HTTP",allow,"Disable methods the application does not need, especially TRACE.",resp.url,confidence="medium"))
    if ports or deep: result["open_ports"]=scan_ports(host)
    for op in result["open_ports"]:
        if op["port"] in (23,445,3306,3389,5432,6379,27017):
            findings.append(Finding(f"PORT-{op['port']}","Sensitive service port open", "medium","Network",f"{op['port']}/{op['service']} open","Restrict with firewall or VPN unless public access is intentional.",host))
    if subdomains or deep or subdomain_map_flag:
        result["subdomains"]=crtsh_subdomains(host)
        result["subdomain_map"]=build_subdomain_map(host,result["subdomains"])
    if cve and techs:
        try: findings.extend(cve_intel(techs,timeout=max(timeout,12)))
        except Exception as e: findings.append(Finding("CVE-INTEL-ERROR","CVE intelligence lookup failed","info","CVE intelligence",str(e),"Retry later or check network access.",url))
    # TLS expiry
    na=result["tls"].get("not_after") if isinstance(result["tls"],dict) else ""
    if na:
        try:
            exp=datetime.strptime(na,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days=(exp-datetime.now(timezone.utc)).days
            result["tls"]["days_remaining"]=days
            if days<30: findings.append(Finding("TLS-EXPIRY","TLS certificate expires soon","medium" if days>=0 else "high","TLS",f"{days} days remaining","Renew the certificate and automate renewal.",host))
        except Exception: pass
    findings.sort(key=lambda f:(SEV_SCORE.get(f.severity,0),f.cvss or 0,f.kev),reverse=True)
    result["findings"]=[asdict(x) for x in findings]
    result["score"]=max(0,100-sum(SEV_SCORE.get(f.severity,0) for f in findings))
    result["finished_at"]=datetime.now(timezone.utc).isoformat()
    return result

def markdown_report(r:dict)->str:
    lines=[f"# HexHunt report",f"",f"Target: {r['target']}",f"Score: {r['score']}/100",f"Started: {r['started_at']}","", "## Technologies"]
    lines += [f"- {t['name']} {t['version']} ({t['confidence']})" for t in r["technologies"]] or ["- None detected"]
    lines += ["","## Findings"]
    for f in r["findings"]:
        extra=[]
        if f.get("cve"): extra.append(f["cve"])
        if f.get("cvss") is not None: extra.append(f"CVSS {f['cvss']}")
        if f.get("kev"): extra.append("CISA KEV")
        if f.get("epss") is not None: extra.append(f"EPSS {f['epss']:.1%}")
        lines += [f"### [{f['severity'].upper()}] {f['title']} {' '.join(extra)}",f"Evidence: {f['evidence']}",f"Fix: {f['recommendation']}",f"URL: {f['url']}",""]
    if r.get("subdomain_map"):
        lines += ["## Subdomain map","```",render_subdomain_map(r["subdomain_map"]),"```",""]
    if r.get("live_cve_feed"):
        lines += [feed_markdown(r["live_cve_feed"])]
    lines += ["## Attack surface",f"Endpoints: {len(r['endpoints'])}",f"Parameters: {', '.join(r['parameters']) or 'none'}",f"Forms: {len(r['forms'])}",f"Subdomains: {len(r['subdomains'])}",f"Open ports: {', '.join(str(x['port']) for x in r['open_ports']) or 'not scanned'}"]
    return "\n".join(lines)+"\n"

def html_report(r:dict)->str:
    rows="".join(f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'])}</td><td>{html.escape(f['recommendation'])}</td></tr>" for f in r["findings"])
    return f"<!doctype html><html><head><meta charset='utf-8'><title>HexHunt report</title><style>body{{font-family:system-ui;margin:40px}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:8px}}</style></head><body><h1>HexHunt report</h1><p>{html.escape(r['target'])} Score {r['score']}/100</p><h2>Subdomain map</h2><pre>{html.escape(render_subdomain_map(r.get('subdomain_map') or {}))}</pre><table><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Fix</th></tr>{rows}</table></body></html>"

# ---------- Live CVE feed ----------
def _nvd_entry(item):
    c=item.get("cve",{}); cid=c.get("id","")
    if not cid: return None
    cvss=None; sev="unknown"
    for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
        arr=(c.get("metrics") or {}).get(key) or []
        if arr:
            d=arr[0].get("cvssData",{}); cvss=d.get("baseScore")
            sev=str(d.get("baseSeverity") or arr[0].get("baseSeverity") or "unknown").lower(); break
    desc=next((d.get("value","") for d in c.get("descriptions",[]) if d.get("lang")=="en"),"")
    return {"cve":cid,"published":c.get("published",""),"last_modified":c.get("lastModified",""),
            "cvss":cvss,"severity":sev,"kev":False,"epss":None,"description":desc[:400],
            "url":f"https://nvd.nist.gov/vuln/detail/{cid}"}

def live_cve_feed(days:int=2,limit:int=20,keyword:str="",timeout:float=20):
    """Latest CVEs from NVD, enriched with CISA KEV and FIRST EPSS. Read only."""
    days=max(1,min(days,30)); limit=max(1,min(limit,100))
    now=datetime.now(timezone.utc); start=now-timedelta(days=days)
    fmt="%Y-%m-%dT%H:%M:%S.000"
    params={"pubStartDate":start.strftime(fmt),"pubEndDate":now.strftime(fmt),"resultsPerPage":100}
    if keyword: params["keywordSearch"]=keyword
    entries=[]; source="NVD"
    r=fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?"+urlencode(params),timeout=timeout)
    if r.status==200:
        try:
            for item in json.loads(r.body).get("vulnerabilities",[]):
                e=_nvd_entry(item)
                if e: entries.append(e)
        except Exception: entries=[]
    # KEV enrichment, also the fallback source if NVD is unavailable
    kev={}
    kr=fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",timeout=timeout,max_bytes=8_000_000)
    if kr.status==200:
        try:
            for v in json.loads(kr.body).get("vulnerabilities",[]): kev[v.get("cveID","")]=v
        except Exception: pass
    if not entries and kev:
        source="CISA KEV (NVD unavailable)"
        recent=sorted(kev.values(),key=lambda v:v.get("dateAdded",""),reverse=True)
        for v in recent:
            if keyword and keyword.lower() not in (v.get("vendorProject","")+" "+v.get("product","")).lower(): continue
            entries.append({"cve":v.get("cveID",""),"published":v.get("dateAdded",""),"last_modified":"",
                "cvss":None,"severity":"known exploited","kev":True,"epss":None,
                "description":(v.get("shortDescription") or v.get("vulnerabilityName",""))[:400],
                "url":f"https://nvd.nist.gov/vuln/detail/{v.get('cveID','')}"})
            if len(entries)>=limit: break
    for e in entries: e["kev"]=e["kev"] or e["cve"] in kev
    entries.sort(key=lambda e:(e["kev"],e["cvss"] or 0,e["published"]),reverse=True)
    entries=entries[:limit]
    if entries:
        er=fetch("https://api.first.org/data/v1/epss?"+urlencode({"cve":",".join(e["cve"] for e in entries)}),timeout=timeout)
        if er.status==200:
            try:
                scores={x["cve"]:float(x["epss"]) for x in json.loads(er.body).get("data",[])}
                for e in entries: e["epss"]=scores.get(e["cve"])
            except Exception: pass
    return {"generated_at":now.isoformat(),"days":days,"keyword":keyword,"source":source,
            "count":len(entries),"entries":entries}

def feed_markdown(feed:dict)->str:
    lines=[f"## Live CVE feed (last {feed.get('days',2)} days, source {feed.get('source','NVD')})",""]
    if feed.get("keyword"): lines.append(f"Keyword: {feed['keyword']}")
    for e in feed.get("entries",[]):
        tags=[e["cve"]]
        if e.get("cvss") is not None: tags.append(f"CVSS {e['cvss']}")
        if e.get("kev"): tags.append("CISA KEV")
        if e.get("epss") is not None: tags.append(f"EPSS {e['epss']:.1%}")
        lines += [f"- **{' '.join(tags)}** ({e.get('published','')[:10]}) {e.get('description','')[:220]}",f"  {e.get('url','')}"]
    if not feed.get("entries"): lines.append("- No entries returned. Check network access and retry.")
    return "\n".join(lines)+"\n"

# ---------- Subdomain map ----------
def build_subdomain_map(host:str,subdomains:list,resolve:bool=True,limit:int=100):
    """Tree of discovered subdomains with parent, depth and resolved addresses."""
    names=sorted({host}|{n.lower().strip().removeprefix("*.") for n in subdomains if n})[:limit+1]
    def resolve_one(name):
        if not resolve: return name,[]
        try: return name,sorted({x[4][0] for x in socket.getaddrinfo(name,None,proto=socket.IPPROTO_TCP)})
        except Exception: return name,[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        resolved=dict(ex.map(resolve_one,names))
    nodes=[]
    for name in names:
        labels=name.split("."); host_labels=host.split(".")
        depth=max(0,len(labels)-len(host_labels))
        parent=".".join(labels[1:]) if depth else ""
        if parent and parent not in names: parent=host
        nodes.append({"name":name,"depth":depth,"parent":parent,
                      "addresses":resolved.get(name,[]),"alive":bool(resolved.get(name))})
    return {"root":host,"count":len(nodes)-1,"alive":sum(1 for n in nodes if n["alive"] and n["depth"]),
            "nodes":nodes}

def render_subdomain_map(smap:dict)->str:
    if not smap or not smap.get("nodes"): return "No subdomains mapped. Run with --subdomain-map or --deep."
    nodes={n["name"]:n for n in smap["nodes"]}
    children={}
    for n in smap["nodes"]:
        if n["depth"]: children.setdefault(n["parent"],[]).append(n["name"])
    lines=[]
    def walk(name,prefix,is_last,is_root=False):
        n=nodes[name]
        mark="" if is_root else ("└─ " if is_last else "├─ ")
        addr=", ".join(n["addresses"][:3]) if n["addresses"] else "no DNS answer"
        lines.append(f"{prefix}{mark}{name}  [{addr}]")
        kids=sorted(children.get(name,[]))
        for i,k in enumerate(kids):
            walk(k,prefix+("" if is_root else ("   " if is_last else "│  ")),i==len(kids)-1)
    walk(smap["root"],"",True,True)
    lines.append(f"Total subdomains: {smap['count']}  Resolving: {smap['alive']}")
    return "\n".join(lines)

# ---------- Screenshot report ----------
def _screenshot_lines(r:dict):
    sev={}
    for f in r.get("findings",[]): sev[f["severity"]]=sev.get(f["severity"],0)+1
    lines=[f"Target: {r.get('target','')}",f"Score: {r.get('score','?')}/100",
           "Tech: "+", ".join((t["name"]+" "+t.get("version","")).strip() for t in r.get("technologies",[])) or "Tech: none",
           "Findings: "+", ".join(f"{k} {v}" for k,v in sorted(sev.items())) or "Findings: none",
           f"Surface: {len(r.get('endpoints',[]))} endpoints, {len(r.get('parameters',[]))} params, {len(r.get('forms',[]))} forms, {len(r.get('subdomains',[]))} subdomains","",
           "Top findings:"]
    for f in r.get("findings",[])[:8]:
        tag=f" {f['cve']}" if f.get("cve") else ""
        lines.append(f"[{f['severity'].upper()}] {f['title']}{tag}")
    feed=(r.get("live_cve_feed") or {}).get("entries",[])
    if feed:
        lines += ["","Live CVE feed:"]
        for e in feed[:5]:
            lines.append(f"{e['cve']} CVSS {e.get('cvss','?')}{' KEV' if e.get('kev') else ''}")
    return lines

def screenshot_report(r:dict,path:str)->str:
    """Shareable screenshot card. PNG via Pillow when available, SVG fallback otherwise."""
    lines=_screenshot_lines(r)
    try:
        from PIL import Image, ImageDraw, ImageFont
    except Exception:
        out=path if path.lower().endswith(".svg") else path.rsplit(".",1)[0]+".svg"
        text="".join(f"<text x='60' y='{150+i*34}' fill='#e6edf3' font-family='monospace' font-size='22'>{html.escape(l[:95])}</text>" for i,l in enumerate(lines))
        svg=(f"<svg xmlns='http://www.w3.org/2000/svg' width='1200' height='800'>"
             f"<rect width='1200' height='800' fill='#0d1117'/>"
             f"<text x='60' y='80' fill='#3fb950' font-family='monospace' font-size='44' font-weight='bold'>HexHunt report</text>{text}</svg>")
        with open(out,"w",encoding="utf-8") as fh: fh.write(svg)
        return out
    img=Image.new("RGB",(1200,800),(13,17,23)); d=ImageDraw.Draw(img)
    def font(size,bold=False):
        for cand in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",):
            try: return ImageFont.truetype(cand,size)
            except Exception: pass
        return ImageFont.load_default()
    d.rectangle([0,0,1200,110],fill=(22,27,34))
    d.text((60,32),"HexHunt report",fill=(63,185,80),font=font(44,True))
    score=r.get("score",0)
    d.rectangle([60,140,1140,168],outline=(48,54,61),width=2)
    d.rectangle([62,142,62+int(1076*max(0,min(score,100))/100),166],fill=(63,185,80) if score>=70 else (210,153,34) if score>=40 else (248,81,73))
    y=200
    for line in lines:
        d.text((60,y),line[:95],fill=(230,237,243),font=font(24,bold=line.startswith("Top") or line.startswith("Live")))
        y+=36
        if y>750: break
    out=path if path.lower().endswith(".png") else path+".png"
    img.save(out)
    return out
