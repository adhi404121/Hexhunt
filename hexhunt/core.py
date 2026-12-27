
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
CONF_WEIGHT={"high":1.0,"medium":0.6,"low":0.3}
@dataclass
class Finding:
    id:str; title:str; severity:str; category:str; evidence:str; recommendation:str
    url:str=""; cvss:float|None=None; cve:str=""; kev:bool=False; epss:float|None=None; confidence:str="medium"
    verified:bool=False; verification:str=""
@dataclass
class Tech:
    name:str; version:str=""; evidence:str=""; confidence:str="medium"
@dataclass
class Response:
    url:str; status:int; headers:dict; body:str; elapsed:float; error:str=""
    set_cookies:list=field(default_factory=list)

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
            return Response(r.geturl(),r.status,{k.lower():v for k,v in r.headers.items()},body,time.time()-start,"",r.headers.get_all("Set-Cookie") or [])
    except HTTPError as e:
        try: body=e.read(200_000).decode("utf-8","replace")
        except Exception: body=""
        return Response(e.geturl() or url,e.code,{k.lower():v for k,v in e.headers.items()},body,time.time()-start,"",e.headers.get_all("Set-Cookie") or [])
    except Exception as e:
        return Response(url,0,{}, "",time.time()-start,f"{type(e).__name__}: {e}")

def parse_csp(value:str)->dict:
    out={}
    for part in value.split(";"):
        bits=part.strip().split()
        if bits: out[bits[0].lower()]=[b.lower() for b in bits[1:]]
    return out

def csp_unsafe_script(value:str)->list:
    """Only script execution directives count. unsafe-inline in style-src is not script XSS evidence."""
    d=parse_csp(value); src=d.get("script-src",d.get("default-src",[]))
    return [x for x in ("'unsafe-inline'","'unsafe-eval'") if x in src]

def parse_cookie(raw:str)->tuple:
    parts=[p.strip() for p in raw.split(";") if p.strip()]
    if not parts: return "","",set()
    name,_,val=parts[0].partition("=")
    attrs={p.split("=",1)[0].strip().lower() for p in parts[1:]}
    return name.strip(),val,attrs

def _vtuple(v:str):
    nums=re.findall(r"\d+",v or "")
    return tuple(int(x) for x in nums[:4]) if nums else None

def _vcmp(a,b):
    a,b=_vtuple(a),_vtuple(b)
    if a is None or b is None: return None
    n=max(len(a),len(b)); a+=(0,)*(n-len(a)); b+=(0,)*(n-len(b))
    return (a>b)-(a<b)

def _norm_product(s:str)->str:
    return re.sub(r"[^a-z0-9]","",(s or "").lower().replace("next.js","nextjs").replace("vue.js","vuejs"))

def cpe_matches(tech,cve:dict)->bool:
    """True only when an NVD CPE configuration names this product and the detected
    version falls inside its vulnerable range. Keyword hits alone never match."""
    if not tech.version: return False
    want=_norm_product(tech.name)
    def walk(node):
        for m in node.get("cpeMatch",[]) or []:
            if not m.get("vulnerable",True): continue
            bits=str(m.get("criteria","")).split(":")
            if len(bits)<6: continue
            product=_norm_product(bits[4]); cpe_ver=bits[5]
            if product!=want: continue
            if cpe_ver not in ("*","-",""):
                if _vcmp(tech.version,cpe_ver)==0: return True
                continue
            ok=True; ranged=False
            for key,op in (("versionStartIncluding",">="),("versionStartExcluding",">"),
                           ("versionEndIncluding","<="),("versionEndExcluding","<")):
                bound=m.get(key)
                if bound:
                    ranged=True; c=_vcmp(tech.version,bound)
                    if c is None: ok=False; break
                    if op==">=" and c<0: ok=False
                    if op==">" and c<=0: ok=False
                    if op=="<=" and c>0: ok=False
                    if op=="<" and c>=0: ok=False
            if ok and ranged: return True
            if ok and not ranged: return True
        return any(walk(c) for c in node.get("children",[]) or [])
    for cfg in cve.get("configurations",[]) or []:
        for node in cfg.get("nodes",[]) or []:
            if walk(node): return True
    return False

SENSITIVE_SIGNATURES={
 "/.git/HEAD":(r"^ref:\s+refs/","git HEAD ref"),
 "/.env":(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=","environment assignments"),
 "/.svn/entries":(r"(?m)^\d+\s*$|svn","svn entries"),
 "/phpinfo.php":(r"phpinfo\(\)|PHP Version","phpinfo output"),
 "/server-status":(r"Apache Server Status|Server uptime","server status page"),
 "/.DS_Store":(r"Bud1","DS_Store header"),
 "/backup.zip":(r"^PK\x03\x04","zip archive header"),
 "/db.sql":(r"(?i)CREATE TABLE|INSERT INTO","SQL dump statements"),
 "/wp-config.php.bak":(r"DB_NAME|DB_PASSWORD|table_prefix","WordPress config"),
 "/config.php.bak":(r"<\?php|\$config|define\s*\(","PHP config source"),
}
def sensitive_signature(path:str,body:str)->str:
    pat,label=SENSITIVE_SIGNATURES.get(path,("",""))
    return label if pat and re.search(pat,body[:60000]) else ""

def dedupe_findings(findings):
    seen={}; out=[]
    for f in findings:
        key=(f.id,f.url,f.title)
        if key in seen: continue
        seen[key]=f; out.append(f)
    return out

def risk_score(findings)->int:
    total=sum(SEV_SCORE.get(f.severity,0)*CONF_WEIGHT.get(f.confidence,0.6) for f in findings)
    return max(0,round(100-total))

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
    """Strong signals only: headers, generator meta, asset paths, cookies, framework
    attributes. A product name mentioned in article text is never a detection."""
    techs=[]; seen=set()
    def add(name,version,evidence,confidence):
        k=name.lower()
        if k in seen:
            for t in techs:
                if t.name.lower()==k and version and not t.version: t.version=version
            return
        seen.add(k); techs.append(Tech(name,version or "",evidence[:140],confidence))
    for raw in (resp.headers.get("server",""),resp.headers.get("x-powered-by","")):
        if raw:
            m=re.match(r"([A-Za-z][A-Za-z0-9 ._-]*?)(?:/([0-9][0-9A-Za-z.-]*))?(?:\s|\(|$)",raw)
            if m: add(m.group(1).strip(),m.group(2) or "",raw,"high")
    gen=parser.metas.get("generator","")
    if gen:
        m=re.match(r"(.+?)(?:\s+([0-9][0-9.]*))?$",gen.strip())
        if m: add(m.group(1).strip(),m.group(2) or "",f"generator meta: {gen}","high")
    body=resp.body; assets="\n".join(parser.scripts)
    cookies=";".join(resp.set_cookies or [resp.headers.get("set-cookie","")])
    rules=[
     ("WordPress",r"(?:wp-content|wp-includes)/",r"ver=([0-9]+\.[0-9.]+)"),
     ("Drupal",r"/sites/default/files/|drupalSettings|data-drupal-",None),
     ("Joomla",r"/media/jui/|/components/com_[a-z_]+/",None),
     ("Next.js",r"/_next/static/|__NEXT_DATA__",None),
     ("React",r"data-reactroot|react(?:\.production)?(?:\.min)?\.js",None),
     ("Vue.js",r"data-v-[0-9a-f]{6,}|vue(?:\.runtime)?(?:\.min)?\.js",None),
     ("Angular",r"ng-version=[\"']([0-9.]+)|angular(?:\.min)?\.js",None),
     ("Shopify",r"cdn\.shopify\.com|Shopify\.theme",None),
    ]
    for name,pat,verpat in rules:
        m=re.search(pat,body+"\n"+assets,re.I)
        if m:
            ver=""
            if m.groups(): ver=next((g for g in m.groups() if g),"") or ""
            if not ver and verpat:
                vm=re.search(verpat,assets)
                if vm: ver=vm.group(1)
            add(name,ver,f"asset or framework marker: {m.group(0)[:80]}","high" if ver else "medium")
    for name,pat in [("jQuery",r"jquery[-/]([0-9]+\.[0-9]+\.[0-9]+)"),
                     ("Bootstrap",r"bootstrap[-/]([0-9]+\.[0-9]+\.[0-9]+)")]:
        m=re.search(pat,assets,re.I)
        if m: add(name,m.group(1),f"versioned asset: {m.group(0)[:80]}","high")
    if re.search(r"(?:^|;)\s*laravel_session=",cookies): add("Laravel","","laravel_session cookie","high")
    if re.search(r"(?:^|;)\s*csrftoken=",cookies) or "csrfmiddlewaretoken" in body: add("Django","","csrftoken cookie or csrfmiddlewaretoken field","high")
    if resp.headers.get("cf-ray") or resp.headers.get("server","").lower()=="cloudflare":
        add("Cloudflare","","cf-ray or server header","high")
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
        # No exact version means no CVE claim. Keyword search alone is a false
        # positive factory, so unversioned tech is skipped entirely.
        if not tech.version: continue
        query=(tech.name+" "+tech.version).strip()
        url="https://services.nvd.nist.gov/rest/json/cves/2.0?"+urlencode({"keywordSearch":query,"resultsPerPage":20})
        rr=fetch(url,timeout=timeout)
        if rr.status!=200: continue
        try: vulns=json.loads(rr.body).get("vulnerabilities",[])
        except Exception: continue
        for item in vulns:
            c=item.get("cve",{}); cid=c.get("id","")
            if not cid or cid in seen: continue
            if not cpe_matches(tech,c): continue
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
            findings.append(Finding("CVE-MATCH",f"{cid} matches detected {query}",sev if sev in SEV_SCORE else "medium","CVE intelligence",desc[:350],"Confirm the vendor advisory and backported patches before reporting. Patch or upgrade if affected.",f"https://nvd.nist.gov/vuln/detail/{cid}",cvss,cid,cid in kev,None,"high",True,f"NVD CPE configuration names {tech.name} and detected version {tech.version} is inside the vulnerable range. Detection evidence: {tech.evidence}"))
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
    final=urlparse(resp.url)
    # Header findings only on a real page response. A WAF or error page missing
    # headers says nothing about the application, so 4xx/5xx are skipped.
    # Missing headers are confirmed with a second request before reporting.
    if 200 <= resp.status < 400:
        csp=resp.headers.get("content-security-policy","")
        missing=[h for h in HEADER_CHECKS if h not in resp.headers]
        if "x-frame-options" in missing and "frame-ancestors" in parse_csp(csp): missing.remove("x-frame-options")
        if final.scheme!="https" and "strict-transport-security" in missing: missing.remove("strict-transport-security")
        if "content-security-policy" in missing and resp.headers.get("content-security-policy-report-only"):
            missing.remove("content-security-policy")
        if missing:
            confirm=fetch(resp.url,timeout=timeout,method="HEAD")
            if confirm.status==0 or confirm.status in (405,501): confirm=fetch(resp.url,timeout=timeout)
            for h in missing:
                if h in confirm.headers: continue
                sev,title,rec=HEADER_CHECKS[h]
                findings.append(Finding("HDR-"+h.upper(),title,sev,"Security headers",
                    f"{h} absent on HTTP {resp.status} response from {resp.url}",rec,resp.url,
                    confidence="high",verified=True,
                    verification="Absent on the page response and on a confirmation request."))
    if final.scheme=="http":
        findings.append(Finding("HTTP-PLAINTEXT","Site served over HTTP","medium","Transport",
            f"Final URL after redirects is {resp.url}","Redirect all traffic to HTTPS and enable HSTS.",resp.url,
            confidence="high",verified=True,verification="Redirect chain ended on plain HTTP."))
    csp=resp.headers.get("content-security-policy","")
    unsafe=csp_unsafe_script(csp) if csp else []
    if unsafe:
        findings.append(Finding("CSP-WEAK","CSP allows unsafe script execution","medium","Security headers",
            f"Script directive allows {' '.join(unsafe)}: {csp[:260]}",
            "Remove unsafe-inline and unsafe-eval from script-src where possible.",resp.url,
            confidence="high",verified=True,verification="Parsed CSP directives; only script-src/default-src counted."))
    # CORS is verified with a real foreign Origin, not guessed from static headers.
    cors=fetch(resp.url,timeout=timeout,headers={"Origin":"https://hexhunt.invalid"})
    acao=cors.headers.get("access-control-allow-origin","")
    acac=cors.headers.get("access-control-allow-credentials","").lower()=="true"
    if acac and acao=="https://hexhunt.invalid":
        findings.append(Finding("CORS-CREDENTIALS","CORS reflects arbitrary origin with credentials","high","CORS",
            "Origin https://hexhunt.invalid was reflected with Access-Control-Allow-Credentials: true",
            "Reflect only trusted origins when credentials are allowed.",resp.url,
            confidence="high",verified=True,verification="Sent a foreign Origin header and the response reflected it with credentials allowed."))
    elif acac and acao=="*":
        findings.append(Finding("CORS-CREDENTIALS","Wildcard CORS with credentials header","low","CORS",
            "Access-Control-Allow-Origin * together with credentials true. Browsers reject this combination for credentialed reads.",
            "Reflect only trusted origins when credentials are allowed.",resp.url,
            confidence="high",verified=True,verification="Observed on a response to a foreign Origin request."))
    # Cookies parsed per Set-Cookie header, attributes only. A flag word inside a
    # cookie value no longer counts, and non session cookies are not flagged for HttpOnly.
    for raw_cookie in (resp.set_cookies or []):
        name,_val,attrs=parse_cookie(raw_cookie)
        if not name: continue
        session_like=bool(re.search(r"sess|auth|token|login|sid",name,re.I))
        if final.scheme=="https" and "secure" not in attrs:
            findings.append(Finding("COOKIE-SECURE",f"Cookie {name} missing Secure flag","medium" if session_like else "low","Cookies",
                f"Set-Cookie {name} attributes: {', '.join(sorted(attrs)) or 'none'}","Set Secure on cookies sent over HTTPS.",resp.url,
                confidence="high",verified=True,verification="Parsed the Set-Cookie attributes for this cookie."))
        if session_like and "httponly" not in attrs:
            findings.append(Finding("COOKIE-HTTPONLY",f"Session cookie {name} missing HttpOnly flag","low","Cookies",
                f"Set-Cookie {name} attributes: {', '.join(sorted(attrs)) or 'none'}","Set HttpOnly on session cookies.",resp.url,
                confidence="high",verified=True,verification="Parsed the Set-Cookie attributes for this cookie."))
        if session_like and "samesite" not in attrs:
            findings.append(Finding("COOKIE-SAMESITE",f"Session cookie {name} missing SameSite flag","low","Cookies",
                f"Set-Cookie {name} attributes: {', '.join(sorted(attrs)) or 'none'}","Set SameSite=Lax or Strict on session cookies.",resp.url,
                confidence="high",verified=True,verification="Parsed the Set-Cookie attributes for this cookie."))
    # Disclosure only when an actual version number is exposed. "server: cloudflare" is not a version.
    for h in ("server","x-powered-by","x-aspnet-version"):
        val=resp.headers.get(h,"")
        if val and re.search(r"\d+\.\d+",val):
            findings.append(Finding("DISCLOSURE-"+h.upper(),"Technology version disclosure","info","Fingerprint",
                f"{h}: {val}","Remove version details where practical.",resp.url,
                confidence="high",verified=True,verification="Header value contains a version number."))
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
    samesite_session=any("samesite" in parse_cookie(c)[2] for c in (resp.set_cookies or []))
    csrf_meta=any("csrf" in k for k in parser.metas)
    for f in result["forms"]:
        names=[i["name"].lower() for i in f["inputs"]]
        tokenish=any(re.search(r"csrf|xsrf|authenticity|_token|nonce|verificationtoken",n) for n in names)
        if f["method"]=="post" and not tokenish and not csrf_meta and not samesite_session:
            # A hint only. Tokens can be added by JavaScript or checked with custom
            # headers, so this is info level and never scored as a vulnerability.
            findings.append(Finding("FORM-CSRF-HINT","POST form without obvious CSRF token","info","Forms",
                f"{f['action']} fields: {', '.join(names) or 'none'}",
                "Confirm server side CSRF protection, custom header checks or SameSite session policy.",f["action"],
                confidence="low",verified=False,
                verification="No token field, csrf meta tag or SameSite session cookie was visible in static HTML. JavaScript added tokens would not be seen."))
        if any(i["type"]=="password" for i in f["inputs"]) and urlparse(f["action"]).scheme!="https":
            findings.append(Finding("FORM-PASSWORD-HTTP","Password form submits over HTTP","high","Forms",f["action"],
                "Submit credentials only over HTTPS.",f["action"],confidence="high",verified=True,
                verification="Password input found in a form whose action URL is plain HTTP."))
    if params:
        findings.append(Finding("ATTACK-SURFACE-PARAMS","Input parameters discovered","info","Attack surface",", ".join(sorted(params)[:40]),"Manually test these parameters inside authorized scope for access control, injection and reflection issues.",resp.url,confidence="high",verified=True,verification="Parameter names collected from same host links and the target URL."))
    # Mixed content is subresources only. A plain http link in an anchor is not mixed content.
    mixed=re.findall(r"<(?:script|img|iframe|link|source|video|audio|embed|object)\b[^>]+(?:src|href|data|poster)=[\"'](http://[^\"']+)",resp.body,re.I)
    if final.scheme=="https" and mixed:
        findings.append(Finding("MIXED-CONTENT","Mixed content subresources found","low","Transport",
            "HTTP subresources on HTTPS page: "+", ".join(mixed[:5]),"Load all subresources over HTTPS.",resp.url,
            confidence="high",verified=True,verification="Matched subresource tags only, anchor links excluded."))
    # Reflection needs two different canaries, absent from the original page, in HTML.
    for k,v in parse_qsl(p.query)[:10]:
        hits=[]
        for canary in ("hexhunt7f3a9c1","hexhunt4b8e2d7"):
            if canary in resp.body: continue
            q=dict(parse_qsl(p.query)); q[k]=canary
            test=urlunparse((p.scheme,p.netloc,p.path,"",urlencode(q),""))
            rr=fetch(test,timeout=timeout)
            ctype=rr.headers.get("content-type","")
            if canary in rr.body and ("html" in ctype or not ctype): hits.append(test)
        if len(hits)==2:
            findings.append(Finding("REFLECTION-CANARY","Parameter value reflected in HTML response","info","Input handling",
                f"Parameter {k} reflected two different benign canaries",
                "Manually verify output encoding in context. Reflection alone is not proof of XSS.",hits[0],
                confidence="medium",verified=True,
                verification="Two distinct canaries, neither present in the original page, both reflected in HTML."))
    # Soft 404 baseline. Single page apps and catch all routes return 200 for every
    # path, which used to make every sensitive path look exposed.
    baseline=fetch(urljoin(resp.url,"/hexhunt-not-found-9f27c1d4"),timeout=timeout,max_bytes=60_000)
    base_hash=hashlib.sha256(baseline.body.encode()).hexdigest() if baseline.body else ""
    result["http"]["soft404_baseline_status"]=baseline.status
    paths=COMMON_PATHS+(SENSITIVE_PATHS if deep else [])
    def probe(path):
        u=urljoin(resp.url,path)
        # Sensitive and docs paths need a body signature, fetched small and never stored.
        if path in SENSITIVE_PATHS or path in ("/api/docs","/swagger","/openapi.json","/.well-known/security.txt","/security.txt"):
            return path,u,fetch(u,timeout=timeout,method="GET",max_bytes=60_000)
        rr=fetch(u,timeout=timeout,method="HEAD")
        if rr.status in (405,501): rr=fetch(u,timeout=timeout,method="GET",max_bytes=50_000)
        return path,u,rr
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for path,u,rr in ex.map(probe,paths):
            same_as_baseline=bool(base_hash) and hashlib.sha256(rr.body.encode()).hexdigest()==base_hash
            if path in SENSITIVE_PATHS and rr.status==200 and not same_as_baseline:
                sig=sensitive_signature(path,rr.body)
                if sig:
                    findings.append(Finding("EXPOSED-PATH","Sensitive file exposed","high","Exposure",
                        f"{path} returned HTTP 200 with {sig} content. Body was not stored in the report.",
                        "Remove the file from web root, rotate any exposed secrets, and verify access logs.",u,
                        confidence="high",verified=True,
                        verification=f"Content signature matched ({sig}) and response differs from the soft 404 baseline (HTTP {baseline.status})."))
                else:
                    findings.append(Finding("EXPOSED-PATH-POSSIBLE","Sensitive path returns distinct 200 response","info","Exposure",
                        f"{path} returned HTTP 200 with content unlike the soft 404 baseline, but no known file signature matched.",
                        "Manually confirm what this path serves before reporting exposure.",u,
                        confidence="low",verified=False,
                        verification="Status and baseline difference only, no content signature."))
            elif path in ("/.well-known/security.txt","/security.txt") and rr.status==200 and re.search(r"(?im)^Contact:\s*\S+",rr.body):
                findings.append(Finding("SECURITY-TXT","security.txt present","info","Disclosure",u,"Keep disclosure contact current.",u,
                    confidence="high",verified=True,verification="File contains a Contact field."))
            elif path in ("/api/docs","/swagger","/openapi.json") and rr.status==200 and not same_as_baseline:
                if re.search(r'"openapi"\s*:|"swagger"\s*:|swagger-ui|redoc',rr.body,re.I):
                    findings.append(Finding("API-DOCS","API documentation appears public","low","Attack surface",
                        f"{path} returned HTTP 200 with OpenAPI or Swagger content",
                        "Confirm public API docs are intentional and contain no internal endpoints.",u,
                        confidence="high",verified=True,verification="OpenAPI or Swagger signature matched and response differs from soft 404 baseline."))
    # Advertised methods are a hint. TRACE is only reported when it actually answers.
    opt=fetch(resp.url,timeout=timeout,method="OPTIONS")
    allow=opt.headers.get("allow","")
    if allow:
        result["http"]["allow_methods"]=allow
        advertised=[m for m in ("PUT","DELETE","CONNECT") if re.search(rf"\b{m}\b",allow.upper())]
        if advertised:
            findings.append(Finding("HTTP-METHODS","Write methods advertised in Allow header","info","HTTP",
                f"Allow: {allow}","Confirm these methods require authentication and are needed.",resp.url,
                confidence="low",verified=False,verification="Allow header only. Methods were not exercised."))
        if re.search(r"\bTRACE\b",allow.upper()):
            tr=fetch(resp.url,timeout=timeout,method="TRACE",max_bytes=20_000)
            if tr.status==200:
                findings.append(Finding("HTTP-TRACE","TRACE method enabled","medium","HTTP",
                    "TRACE request returned HTTP 200","Disable TRACE on the server.",resp.url,
                    confidence="high",verified=True,verification="A TRACE request was answered with HTTP 200."))
    if ports or deep: result["open_ports"]=scan_ports(host)
    for op in result["open_ports"]:
        if op["port"] in (23,445,3306,3389,5432,6379,27017):
            # Confirm with a second connection so a transient accept is not reported.
            try:
                with socket.create_connection((host,op["port"]),timeout=2): confirmed=True
            except Exception: confirmed=False
            if confirmed:
                findings.append(Finding(f"PORT-{op['port']}","Sensitive service port open","medium","Network",
                    f"{op['port']}/{op['service']} accepted two TCP connections",
                    "Restrict with firewall or VPN unless public access is intentional.",host,
                    confidence="high",verified=True,verification="Two separate TCP connections succeeded."))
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
            if days<30: findings.append(Finding("TLS-EXPIRY","TLS certificate expires soon","medium" if days>=0 else "high","TLS",f"{days} days remaining, expires {na}","Renew the certificate and automate renewal.",host,confidence="high",verified=True,verification="Expiry read from the certificate presented in the TLS handshake."))
        except Exception: pass
    findings=dedupe_findings(findings)
    findings.sort(key=lambda f:(SEV_SCORE.get(f.severity,0)*CONF_WEIGHT.get(f.confidence,0.6),f.cvss or 0,f.kev),reverse=True)
    result["findings"]=[asdict(x) for x in findings]
    result["score"]=risk_score(findings)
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
        lines += [f"### [{f['severity'].upper()}] {f['title']} {' '.join(extra)}",
                  f"Confidence: {f.get('confidence','medium')}  Verified: {'yes' if f.get('verified') else 'no'}",
                  f"Evidence: {f['evidence']}"]
        if f.get("verification"): lines.append(f"Verification: {f['verification']}")
        lines += [f"Fix: {f['recommendation']}",f"URL: {f['url']}",""]
    if r.get("subdomain_map"):
        lines += ["## Subdomain map","```",render_subdomain_map(r["subdomain_map"]),"```",""]
    if r.get("live_cve_feed"):
        lines += [feed_markdown(r["live_cve_feed"])]
    lines += ["## Attack surface",f"Endpoints: {len(r['endpoints'])}",f"Parameters: {', '.join(r['parameters']) or 'none'}",f"Forms: {len(r['forms'])}",f"Subdomains: {len(r['subdomains'])}",f"Open ports: {', '.join(str(x['port']) for x in r['open_ports']) or 'not scanned'}"]
    return "\n".join(lines)+"\n"

def html_report(r:dict)->str:
    rows="".join(f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f.get('confidence',''))}{' verified' if f.get('verified') else ''}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'])}<br><em>{html.escape(f.get('verification',''))}</em></td><td>{html.escape(f['recommendation'])}</td></tr>" for f in r["findings"])
    return f"<!doctype html><html><head><meta charset='utf-8'><title>HexHunt report</title><style>body{{font-family:system-ui;margin:40px}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:8px}}</style></head><body><h1>HexHunt report</h1><p>{html.escape(r['target'])} Score {r['score']}/100</p><h2>Subdomain map</h2><pre>{html.escape(render_subdomain_map(r.get('subdomain_map') or {}))}</pre><table><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Evidence</th><th>Fix</th></tr>{rows}</table></body></html>"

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
