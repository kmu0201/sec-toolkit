#!/usr/bin/env python3
"""사이트 전수 검사: 내부 링크·앵커, 메타 태그, JSON-LD, 중복 id, 사이트맵/robots 일관성,
외부 데이터 전송 코드 부재, 필수 파일 존재 여부."""
import html as html_lib
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = "https://networktool.modudot.com/"
PAGES = ["index.html", "about.html", "privacy.html", "terms.html", "guide-ports.html", "phishing-check.html",
         "email-header.html", "regex.html", "hash.html", "404.html"]
ADSENSE_TAG = ('<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js'
               '?client=ca-pub-3354868182171200" crossorigin="anonymous"></script>')
ADSENSE_PAGES = ["index.html", "about.html", "privacy.html", "terms.html", "guide-ports.html", "phishing-check.html",
                 "email-header.html", "regex.html", "hash.html"]
CONTACT_PAGES = PAGES
TOOL_HASHES = {"cidr", "ports", "ioc", "codec", "password"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
        "param", "source", "track", "wbr"}

errors = []
warnings = []


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = []
        self.stack = []
        self.links = []          # (href, attrs)
        self.scripts = []
        self.linksheets = []
        self.images = []
        self.metas = {}
        self.title = ""
        self.html_attrs = {}
        self._in_title = False
        self._in_jsonld = False
        self.jsonld_blocks = []
        self.copy_targets = []
        self.tabs = []
        self.panels = []
        self.id_set = set()
        self.text = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag not in VOID:
            self.stack.append(tag)
        if tag == "html":
            self.html_attrs = a
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        if tag == "script":
            if "src" in a:
                self.scripts.append(a["src"])
            if a.get("type") == "application/ld+json":
                self._in_jsonld = True
                self.jsonld_blocks.append("")
        if tag == "link":
            rel = (a.get("rel") or "").lower()
            if "stylesheet" in rel:
                self.linksheets.append(a.get("href", ""))
        if tag == "img" and "src" in a:
            self.images.append(a["src"])
        if tag == "meta":
            key = a.get("name") or a.get("property")
            if key:
                self.metas[key] = a.get("content", "")
        if tag == "title":
            self._in_title = True
        if "data-copy-target" in a:
            self.copy_targets.append(a["data-copy-target"])
        if "data-tool" in a:
            self.tabs.append((a.get("id", ""), a["data-tool"], a.get("aria-controls", "")))
        if tag == "section" and "panel-" in a.get("id", ""):
            self.panels.append(a["id"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "script" and self._in_jsonld:
            self._in_jsonld = False
        if tag not in VOID and self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_jsonld:
            self.jsonld_blocks[-1] += data
        self.text.append(data)


pages = {}
for name in PAGES:
    path = ROOT / name
    if not path.exists():
        errors.append(f"필수 페이지 없음: {name}")
        continue
    p = Page()
    p.feed(path.read_text(encoding="utf-8"))
    pages[name] = p
    if len(p.ids) != len(set(p.ids)):
        dupes = sorted({i for i in p.ids if p.ids.count(i) > 1})
        errors.append(f"{name}: 중복 id {dupes}")
    p.id_set = set(p.ids)
    if p.html_attrs.get("lang") != "ko":
        errors.append(f"{name}: <html lang='ko'> 누락")
    if len(p.title.strip()) < 10:
        errors.append(f"{name}: title 누락/짧음")
    for key in ("description", "viewport", "robots", "theme-color"):
        if not p.metas.get(key):
            errors.append(f"{name}: meta {key} 누락")
    if name == "404.html":
        # noindex 404 페이지는 OG/canonical 메타를 두지 않는다
        if "noindex" not in p.metas.get("robots", ""):
            errors.append("404.html: robots noindex 누락")
    else:
        for key in ("og:title", "og:description", "og:url", "og:type"):
            if not p.metas.get(key):
                errors.append(f"{name}: {key} 누락")
        canonical = None
        raw = (ROOT / name).read_text(encoding="utf-8")
        m = re.search(r'<link rel="canonical" href="([^"]+)"', raw)
        if m:
            canonical = m.group(1)
        if not canonical or not canonical.startswith(BASE):
            errors.append(f"{name}: canonical 누락 또는 BASE 불일치 ({canonical})")
        if p.metas.get("og:url") and canonical and p.metas["og:url"] != canonical:
            errors.append(f"{name}: og:url({p.metas['og:url']}) != canonical({canonical})")
    raw = (ROOT / name).read_text(encoding="utf-8")
    for src in p.scripts:
        if src == ADSENSE_TAG.split('src="')[1].split('"')[0]:
            pass  # 활성 Google AdSense 스크립트만 허용
        elif re.match(r"^https?://", src) or src.startswith("//"):
            errors.append(f"{name}: 외부 스크립트 금지: {src}")
        else:
            target = ROOT / src.split("?")[0].lstrip("./")
            if not target.exists():
                errors.append(f"{name}: 스크립트 파일 없음: {src}")
    for href in p.linksheets:
        if re.match(r"^https?://", href) or href.startswith("//"):
            errors.append(f"{name}: 외부 스타일시트 금지: {href}")
        else:
            target = ROOT / href.split("?")[0].lstrip("./")
            if not target.exists():
                errors.append(f"{name}: 스타일시트 파일 없음: {href}")
    for img in p.images:
        if re.match(r"^https?://", img):
            errors.append(f"{name}: 외부 이미지 금지: {img}")

for name, p in pages.items():
    raw = (ROOT / name).read_text(encoding="utf-8")
    # 내부 링크 검사
    for href in p.links:
        if not href or href.startswith(("http://", "https://", "mailto:", "tel:", "javascript:")):
            continue
        parsed = urlparse(href)
        path_part = unquote(parsed.path)
        frag = parsed.fragment
        if path_part in ("", "./"):
            target_page = name
        else:
            target_file = (ROOT / path_part.lstrip("./")).resolve()
            try:
                rel = target_file.relative_to(ROOT)
            except ValueError:
                errors.append(f"{name}: 사이트 밖 내부 링크: {href}")
                continue
            if not target_file.exists():
                errors.append(f"{name}: 깨진 링크: {href}")
                continue
            target_page = rel.name if rel.name in pages else None
            if target_page is None and target_file.is_dir():
                target_page = "index.html"
        if frag and target_page and target_page in pages:
            allowed = set(pages[target_page].id_set)
            if target_page == "index.html":
                allowed |= TOOL_HASHES  # 탭 해시는 JS로 처리
            if frag not in allowed:
                errors.append(f"{name}: 없는 앵커 #{frag} → {target_page} ({href})")
    # data-copy-target 대상 존재
    for tid in p.copy_targets:
        if tid not in p.id_set:
            errors.append(f"{name}: data-copy-target '{tid}' 대상 id 없음")
    # 외부 자동 요청 태그(iframe, form action 외부 등) 금지
    if re.search(r"<iframe\b", raw, re.I):
        errors.append(f"{name}: iframe 사용 금지(외부 요청 방지)")
    for act in re.findall(r'<form[^>]*action="([^"]+)"', raw, re.I):
        if act.startswith("http"):
            errors.append(f"{name}: 외부 form action 금지: {act}")

# index 전용 검사
idx = pages.get("index.html")
if idx:
    if len(idx.tabs) != 5:
        errors.append(f"index.html: 도구 탭 5개 기대, 실제 {len(idx.tabs)}")
    if len(idx.panels) != 5:
        errors.append(f"index.html: 도구 패널 5개 기대, 실제 {len(idx.panels)}")
    tab_names = [t[1] for t in idx.tabs]
    if sorted(tab_names) != sorted(TOOL_HASHES):
        errors.append(f"index.html: 도구 이름 불일치 {tab_names}")
    for tid, tool, controls in idx.tabs:
        if controls != f"panel-{tool}":
            errors.append(f"index.html: aria-controls 불일치 {tid} -> {controls}")
        if controls not in idx.id_set:
            errors.append(f"index.html: 패널 id 없음 {controls}")
    if len(idx.jsonld_blocks) == 0:
        errors.append("index.html: JSON-LD 없음")
    for block in idx.jsonld_blocks:
        try:
            data = json.loads(block)
            graph = data.get("@graph", [data])
            types = [g.get("@type") for g in graph]
            if "WebApplication" not in types:
                errors.append("index.html: JSON-LD WebApplication 없음")
            for g in graph:
                for url_key in ("url", "@id"):
                    if isinstance(g.get(url_key), str) and not g[url_key].startswith(BASE):
                        errors.append(f"index.html: JSON-LD {url_key} BASE 불일치: {g[url_key]}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"index.html: JSON-LD 파싱 실패: {exc}")
    # app.js가 참조하는 id가 index.html에 있는지
    app_js = (ROOT / "app.js").read_text(encoding="utf-8")
    referenced = set(re.findall(r'byId\("([a-z0-9-]+)"\)', app_js))
    referenced |= set(re.findall(r'setText\("([a-z0-9-]+)"', app_js))
    referenced |= set(re.findall(r'data-copy-target="([a-z0-9-]+)"', app_js))
    for rid in sorted(referenced):
        if rid not in idx.id_set:
            errors.append(f"app.js가 참조하는 id가 index.html에 없음: {rid}")
    # 필수 키워드/문구
    text_all = "".join(idx.text) + (ROOT / "index.html").read_text(encoding="utf-8")
    for kw in ("CIDR", "서브넷", "방화벽", "IOC", "JWT", "Base64", "SHA-256", "비밀번호"):
        if kw not in text_all:
            errors.append(f"index.html: 핵심 키워드 '{kw}' 누락")
    # AdSense 슬롯
    raw_idx = (ROOT / "index.html").read_text(encoding="utf-8")
    if "ad-slot" not in raw_idx:
        errors.append("index.html: AdSense 슬롯 누락")
    # FAQPage JSON-LD (4문항) — 화면 FAQ와 같은 문구인지 확인
    faq_names = []
    for block in idx.jsonld_blocks:
        data = json.loads(block)
        for g in data.get("@graph", [data]):
            if g.get("@type") == "FAQPage":
                for q in g.get("mainEntity", []):
                    faq_names.append(q.get("name", ""))
    if len(faq_names) != 4:
        errors.append(f"index.html: FAQPage JSON-LD 문항 4개 기대, 실제 {len(faq_names)}")
    for qn in faq_names:
        if qn not in html_lib.unescape(raw_idx):
            errors.append(f"index.html: FAQPage 질문이 화면에 없음: {qn}")
    faq_sec = re.search(r'<section class="section-tight" aria-labelledby="faq-title">.*?</section>', raw_idx, re.S)
    summaries = re.findall(r"<summary>(.*?)</summary>", faq_sec.group(0)) if faq_sec else []
    if len(summaries) != 4:
        errors.append(f"index.html: 화면 FAQ 4개 기대, 실제 {len(summaries)}")
    if len(idx.metas.get("description", "")) > 155:
        errors.append(f"index.html: meta description 155자 초과 ({len(idx.metas.get('description', ''))}자)")
    if "keywords" in idx.metas:
        errors.append("index.html: meta keywords 잔재")

# 활성 AdSense 스크립트·연락처·템플릿 잔재 검사
for name in ADSENSE_PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if raw.count(ADSENSE_TAG) != 1:
        errors.append(f"{name}: 활성 AdSense 스크립트(ca-pub-3354868182171200) 1개 기대, 실제 {raw.count(ADSENSE_TAG)}")
    if 'ca-pub-XXXXXXXXXXXXXXXX' in raw or '발급받은_값' in raw or '[BASE_URL]' in raw:
        errors.append(f"{name}: 템플릿 잔재(placeholder/BASE_URL) 남음")
for name in CONTACT_PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if 'contact@modudot.com' not in raw:
        errors.append(f"{name}: 운영자 연락처 contact@modudot.com 누락")
    if re.search(r"[A-Za-z0-9._%+-]+@naver\.com", raw):
        errors.append(f"{name}: 개인 이메일(@naver.com) 남음")
for name in ("about.html", "privacy.html", "terms.html"):
    raw = (ROOT / name).read_text(encoding="utf-8")
    if 'mailto:contact@modudot.com' not in raw:
        errors.append(f"{name}: mailto:contact@modudot.com 링크 누락")

# 실전 가이드(guide-ports.html) 전용 검사
if (ROOT / "guide-ports.html").exists():
    g = pages["guide-ports.html"]
    guide_raw = (ROOT / "guide-ports.html").read_text(encoding="utf-8")
    g_types = []
    g_faq = []
    for block in g.jsonld_blocks:
        try:
            data = json.loads(block)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"guide-ports.html: JSON-LD 파싱 실패: {exc}")
            continue
        for node in data.get("@graph", [data]):
            g_types.append(node.get("@type"))
            if node.get("@type") == "FAQPage":
                g_faq = node.get("mainEntity", [])
    for need in ("Article", "BreadcrumbList", "FAQPage"):
        if need not in g_types:
            errors.append(f"guide-ports.html: JSON-LD {need} 누락")
    if len(g_faq) != 4:
        errors.append(f"guide-ports.html: FAQPage 4문항 기대, 실제 {len(g_faq)}")
    for q in g_faq:
        if q.get("name", "") not in html_lib.unescape(guide_raw):
            errors.append(f"guide-ports.html: FAQPage 질문이 화면에 없음: {q.get('name')}")
    gfaq_block = re.search(r'<h2 id="faq">.*?(?=<h2)', guide_raw, re.S)
    if len(re.findall(r"<summary>", gfaq_block.group(0) if gfaq_block else "")) != 4:
        errors.append("guide-ports.html: 화면 FAQ 4개 기대")
    if len(g.title.strip()) > 70:
        errors.append(f"guide-ports.html: title 너무 김 ({len(g.title.strip())}자)")
    if not (10 <= len(g.metas.get("description", "")) <= 155):
        errors.append(f"guide-ports.html: meta description 길이 부적절 ({len(g.metas.get('description', ''))}자)")
    m_body = re.search(r'<article class="prose">(.*?)</article>', guide_raw, re.S)
    if not m_body:
        errors.append("guide-ports.html: <article class=\"prose\"> 누락")
    else:
        txt = re.sub(r"<[^>]+>", " ", m_body.group(1))
        txt = html_lib.unescape(re.sub(r"\s+", " ", txt))
        body_nonspace = len(re.sub(r"\s", "", txt))
        if not (2500 <= body_nonspace <= 3500):
            errors.append(f"guide-ports.html: 본문 공백 제외 {body_nonspace}자 (2,500~3,500 기대)")
        else:
            print(f"guide-ports.html 본문: 공백 제외 {body_nonspace}자 · FAQ {len(g_faq)}개")
    if 'href="./index.html#ports"' not in guide_raw:
        errors.append("guide-ports.html: index.html 포트 검색 CTA 링크 누락")
    if '<h1' not in guide_raw or len(re.findall(r"<h1[ >]", guide_raw)) != 1:
        errors.append("guide-ports.html: h1 1개 기대")
    if len(g.html_attrs.get("lang", "")) and g.html_attrs.get("lang") != "ko":
        errors.append("guide-ports.html: lang=ko 누락")

# app.js: 외부 데이터 전송 코드 금지
app_js = (ROOT / "app.js").read_text(encoding="utf-8")
# 문자열 안의 링크는 허용하되, 전송 API 호출 패턴은 금지
forbidden = [r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"sendBeacon", r"\bWebSocket\b", r"\bEventSource\b",
             r"importScripts", r"navigator\.connection", r"\.submit\s*\(", r"axios"]
for pat in forbidden:
    if re.search(pat, app_js):
        errors.append(f"app.js: 외부 전송/네트워크 호출 패턴 발견: {pat}")
# app.js에서 http(s) URL은 외부 조회 링크 용도만 존재해야 함
urls = set(re.findall(r"https?://[a-zA-Z0-9./_-]+", app_js))
allowed_hosts = {"www.abuseipdb.com", "www.virustotal.com"}
for u in sorted(urls):
    host = urlparse(u).netloc
    if host not in allowed_hosts:
        errors.append(f"app.js: 허용되지 않은 외부 URL: {u}")
# CSS 외부 요청 금지
css = (ROOT / "style.css").read_text(encoding="utf-8")
if re.search(r"@import", css):
    errors.append("style.css: @import 사용 금지")
for m in re.findall(r"url\((http[^)]+)\)", css):
    errors.append(f"style.css: 외부 url() 금지: {m}")

# robots / sitemap / ads.txt / .nojekyll / favicon
robots = (ROOT / "robots.txt").read_text(encoding="utf-8") if (ROOT / "robots.txt").exists() else ""
if f"Sitemap: {BASE}sitemap.xml" not in robots:
    errors.append("robots.txt: Sitemap 주소 불일치")
if "Allow: /" not in robots:
    errors.append("robots.txt: Allow: / 누락")
if "[BASE_URL]" in robots or "example.com" in robots:
    errors.append("robots.txt: 템플릿 잔재 남음")
sitemap_path = ROOT / "sitemap.xml"
if not sitemap_path.exists():
    errors.append("sitemap.xml 없음")
else:
    try:
        tree = ET.parse(sitemap_path)
        ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locs = [el.text for el in tree.findall(".//s:loc", ns)]
        expected = {BASE, BASE + "about.html", BASE + "privacy.html", BASE + "terms.html",
                    BASE + "guide-ports.html", BASE + "phishing-check.html",
                    BASE + "email-header.html", BASE + "regex.html", BASE + "hash.html"}
        if set(locs) != expected:
            errors.append(f"sitemap.xml: URL 집합 불일치 {sorted(set(locs) ^ expected)}")
        for loc in locs:
            rel = loc.replace(BASE, "") or "index.html"
            if not (ROOT / rel).exists():
                errors.append(f"sitemap.xml: 파일 없음 {loc}")
        lastmods = tree.findall(".//s:lastmod", ns)
        if not lastmods:
            errors.append("sitemap.xml: lastmod 누락")
        for lm in lastmods:
            if (lm.text or "").strip() != "2027-01-03":
                errors.append(f"sitemap.xml: lastmod 2027-01-03 아님 ({lm.text})")
        sm_raw = sitemap_path.read_text(encoding="utf-8")
        if "[BASE_URL]" in sm_raw or "example.com" in sm_raw:
            errors.append("sitemap.xml: 템플릿 잔재 남음")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"sitemap.xml: 파싱 실패 {exc}")
for req in ("ads.txt", "_config.yml", "favicon.svg", "style.css", "app.js", "README.md", "robots.txt"):
    if not (ROOT / req).exists():
        errors.append(f"필수 파일 없음: {req}")
if (ROOT / ".nojekyll").exists():
    errors.append(".nojekyll 존재 — Jekyll exclude(tests/·README.md 미배포)가 적용되지 않음")
else:
    cfg = (ROOT / "_config.yml").read_text(encoding="utf-8") if (ROOT / "_config.yml").exists() else ""
    if not ("exclude:" in cfg and "tests" in cfg and "README.md" in cfg):
        errors.append("_config.yml: tests·README.md 배포 제외(exclude) 누락")
ads = (ROOT / "ads.txt").read_text(encoding="utf-8") if (ROOT / "ads.txt").exists() else ""
if "pub-" not in ads:
    warnings.append("ads.txt: 게시자 ID 안내 주석만 있음(애드센스 승인 후 교체 필요)")

# 12) 오프라인 캐시 + 헤더 설치 버튼(v14) · 개별 manifest 없음
pwa_pages = ['index.html', 'about.html', 'privacy.html', 'terms.html', 'guide-ports.html', 'phishing-check.html',
             'email-header.html', 'regex.html', 'hash.html']
if (ROOT / "manifest.json").exists():
    errors.append("PWA: 개별 manifest.json 이 아직 존재함")
if not all((ROOT / f).is_file() for f in ["icon-192.png", "icon-512.png", "icon-maskable-192.png", "icon-maskable-512.png", "apple-touch-icon.png"]):
    errors.append("PWA: 아이콘 파일 누락")
sw_js = (ROOT / "sw.js").read_text(encoding="utf-8") if (ROOT / "sw.js").is_file() else ""
if "const VERSION = 'v20';" not in sw_js:
    errors.append("PWA sw.js: VERSION v20 아님")
pwa_core = re.findall(r"'\./[^']*'", sw_js.split("const CORE = [")[1].split("];")[0]) if "const CORE = [" in sw_js else []
if not (len(pwa_core) >= 10 and all(c == "'./'" or (ROOT / c.strip("'").split("?")[0].lstrip("./")).exists() for c in pwa_core)):
    errors.append(f"PWA sw.js: 프리캐시 CORE {len(pwa_core)}개 중 없는 로컬 파일 존재")
if "'./guide-ports.html'" not in pwa_core:
    errors.append("PWA sw.js: 프리캐시 CORE에 guide-ports.html 누락")
if "'./phishing-check.html'" not in pwa_core:
    errors.append("PWA sw.js: 프리캐시 CORE에 phishing-check.html 누락")
for need_core in ("'./email-header.html'", "'./regex.html'", "'./hash.html'",
                  "'./email-header.js?v=20'", "'./regex-core.js?v=20'", "'./regex-worker.js?v=20'",
                  "'./regex-tool.js?v=20'", "'./hash-tool.js?v=20'"):
    if need_core not in pwa_core:
        errors.append(f"PWA sw.js: 프리캐시 CORE에 {need_core} 누락")
if ("'./style.css?v=20'" not in pwa_core or "'./app.js?v=20'" not in pwa_core or
        "'./pwa.js?v=20'" not in pwa_core or "'./phishing.js?v=20'" not in pwa_core):
    errors.append("PWA sw.js: CORE CSS·JS ?v=20 버전 불일치")
if "request.destination === 'style'" not in sw_js or "request.destination === 'script'" not in sw_js or "isCode" not in sw_js:
    errors.append("PWA sw.js: CSS·JS network-first 누락")
if "./manifest.json" in sw_js or "manifest.json" in sw_js.split("const CORE = [")[1].split("];")[0]:
    errors.append("PWA sw.js: 프리캐시에 manifest.json 이 남음")
if not ("skipWaiting" in sw_js and "clients.claim" in sw_js and "caches.delete" in sw_js):
    errors.append("PWA sw.js: skipWaiting·clients.claim·옛 캐시 삭제 누락")
pwa_js = (ROOT / "pwa.js").read_text(encoding="utf-8") if (ROOT / "pwa.js").is_file() else ""
if not ("serviceWorker.register" in pwa_js and "sw.js" in pwa_js and "innerHTML" not in pwa_js):
    errors.append("PWA pwa.js: 서비스 워커 등록·innerHTML 미사용 아님")
if not ("navMobileToggle" in pwa_js and "https://modudot.com/install" in pwa_js and "pwaInstallBtn" not in pwa_js and "beforeinstallprompt" not in pwa_js):
    errors.append("PWA pwa.js: 모바일 메뉴 로직 누락 또는 옛 설치 버튼 로직 잔존")
if "pwaInstallBar" in pwa_js:
    errors.append("PWA pwa.js: 옛 설치 바 코드가 남음")
for pname in pwa_pages + ['404.html']:
    body = (ROOT / pname).read_text(encoding="utf-8")
    if ('rel="manifest"' in body or 'apple-mobile-web-app' in body or 'pwaInstallBar' in body
            or 'pwa-install-bar' in body):
        errors.append(f"PWA {pname}: 개별 manifest·설치 바가 남음")
    if (body.count('class="pwa-install-btn" href="https://modudot.com/install"') != 1
            or 'id="pwaInstallBtn"' in body or 'id="pwaInstallTip"' in body or 'hidden aria-label="앱 설치"' in body):
        errors.append(f"PWA {pname}: 헤더 설치 링크(https://modudot.com/install) 1개 누락 또는 옛 숨김 버튼 잔존")
    if pname != '404.html':
        if not ('<link rel="apple-touch-icon" href="./apple-touch-icon.png">' in body
                and '<script src="./pwa.js?v=20" defer></script>' in body):
            errors.append(f"PWA {pname}: apple 아이콘·pwa.js?v=20 연결 누락")
print(f"PWA 검사: 헤더 설치 링크(/install) · sw.js v20 오프라인 캐시 · 페이지 {len(pwa_pages)}개")

# 통일 헤더: 모두닷 홈과 같은 유리 네이비 1줄 (기존 2단 헤더·초록 버튼 제거)
css = (ROOT / "style.css").read_text(encoding="utf-8")
hs = css.index(".site-header {")
he = css.index(".brand-text {", hs)
head_css = css[hs:he]
for need in ["background: rgba(11, 37, 69, 0.92);", "backdrop-filter: saturate(140%) blur(14px);",
             "border-bottom: 1px solid rgba(255, 255, 255, 0.10);", "min-height: 60px;"]:
    if need not in head_css:
        errors.append(f"style.css: 통일 헤더에 '{need}' 누락")
if ".header-inner { min-height: 54px;" not in css or ".site-nav a.nav-link { display: none; }" not in css:
    errors.append("style.css: 모바일 헤더 54px·≡ 시트 규칙 누락")
if ".modudot-bar" in css or ".modudot-toggle" in css or ".nav-toggle" in css:
    errors.append("style.css: 옛 2단 헤더(.modudot-bar/.modudot-toggle/.nav-toggle) 잔존")
if "radial-gradient" in css or "linear-gradient(180deg" in css or "linear-gradient(160deg" in css:
    errors.append("style.css: 히어로·탭 선택 그라데이션 잔존")
if ".hero {\n  background: #0b2545;" not in css or ".page-head {\n  background: #0b2545;" not in css:
    errors.append("style.css: 히어로·페이지 상단 단색 #0b2545 아님")
for need, label in [(".pwa-install-btn {", "설치 버튼"), ("height: 32px;", "설치 버튼 32px"), ("text-decoration: none;", "설치 링크 밑줄 없음"),
                    (".theme-toggle {", "테마 토글"), (".nav-more-menu {", "모바일 ≡ 시트")]:
    if need not in css:
        errors.append(f"style.css: {label} 스타일 누락 ({need})")
print("통일 헤더: 유리 네이비 1줄 · 설치 32px · 테마 토글 · 모바일 ≡ 시트 확인")

# 모두닷 서비스 드롭다운: 최종 3그룹 9개 서비스
EXPECTED_GROUPS = [
    ("💰 생활·금융", ["생활·금융 계산기", "계약·서류 점검", "오늘 환율"]),
    ("📁 문서·이미지", ["이미지 편집기", "PDF 생성·편집기", "엑셀·CSV 변환기"]),
    ("💼 비즈니스", ["QR 생성기", "SEO·마케팅 도구", "네트워크·보안 도구"]),
]
EXPECTED_URLS = ["https://calculator.modudot.com/", "https://doccheck.modudot.com/",
                 "https://exchange.modudot.com/", "https://imagetool.modudot.com/",
                 "https://pdftool.modudot.com/", "https://sheettool.modudot.com/",
                 "https://qrtool.modudot.com/", "https://seotool.modudot.com/",
                 "https://networktool.modudot.com/"]
for name in PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    m = re.search(r'id="modudot-menu-life"[^>]*>(.*?)\n        </div>\n      </details>', raw, re.S)
    if not m:
        errors.append(f"{name}: 모두닷 서비스 메뉴 없음")
        continue
    menu_html = m.group(1)
    titles = re.findall(r'<span class="modudot-menu-title"[^>]*>([^<]+)</span>', menu_html)
    if titles != [t for t, _ in EXPECTED_GROUPS]:
        errors.append(f"{name}: 서비스 메뉴 3그룹 제목 불일치 {titles}")
    groups = re.findall(r'<div class="modudot-menu-group"[^>]*>(.*?)</div>', menu_html, re.S)
    group_names = [re.findall(r'>([^<>]+)</a>', g) for g in groups]
    if group_names != [n for _, n in EXPECTED_GROUPS]:
        errors.append(f"{name}: 서비스 메뉴 3그룹 9개 구성 불일치 {group_names}")
    urls = re.findall(r'<a href="([^"]+)"', menu_html)
    if urls != EXPECTED_URLS:
        errors.append(f"{name}: 서비스 링크 9개 순서 불일치 {urls}")
    want_cur = 2 if name == 'guide-ports.html' else 1
    if raw.count('aria-current="page"') != want_cur or 'href="https://networktool.modudot.com/" aria-current="page">네트워크·보안 도구</a>' not in raw:
        errors.append(f"{name}: 현재 페이지(네트워크·보안 도구) aria-current 표시 오류")
    hdr = re.search(r'<header class="site-header">.*?</header>', raw, re.S)
    if not hdr:
        errors.append(f"{name}: 통일 헤더 없음")
    else:
        h = hdr.group(0)
        order = [h.index('class="pwa-install-btn" href="https://modudot.com/install"'), h.index('<details class="nav-tools">'),
                 h.index('href="./guide-ports.html"'), h.index('href="https://modudot.com/about"')]
        if order != sorted(order):
            errors.append(f"{name}: 헤더 순서(설치 → 전체 도구 → 가이드 → 소개) 오류")
        if h.count('<details class="nav-more">') != 1 or 'id="navMobileToggle"' not in h:
            errors.append(f"{name}: 모바일 ≡ 시트 누락")
        if 'id="theme-toggle"' not in h or 'id="theme-toggle-mobile"' not in h:
            errors.append(f"{name}: 테마 토글(헤더·≡ 시트) 누락")
        if h.count('<a class="brand" href="https://modudot.com/"') != 1 or '<span class="brand-mark" aria-hidden="true">m</span>' not in h:
            errors.append(f"{name}: 헤더 브랜드 m 모두닷 누락")
        if 'modudot-bar' in raw or 'modudot-toggle' in raw:
            errors.append(f"{name}: 옛 2단 헤더 잔존")
if ".modudot-menu-group {" not in css or ".modudot-menu-title {" not in css or "min-width: 224px" not in css:
    errors.append("style.css: 3그룹 드롭다운 스타일(.modudot-menu-group·.modudot-menu-title) 누락")
# 푸터 표기 통일 — 모두닷 브랜드·개인정보 처리방침·이용약관·연도
for name in PAGES + ['404.html']:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if "모두닷 · 네트워크·보안 도구" not in raw:
        errors.append(f"{name}: 푸터 브랜드 '모두닷 · 네트워크·보안 도구' 누락")
    if '>개인정보 처리방침</a>' not in raw:
        errors.append(f"{name}: 푸터 '개인정보 처리방침' 링크 표기 누락")
    if '>이용약관</a>' not in raw:
        errors.append(f"{name}: 푸터 '이용약관' 링크 표기 누락")
    if '>개인정보처리방침</a>' in raw or '>이용약관·면책 고지</a>' in raw:
        errors.append(f"{name}: 옛 푸터 표기(개인정보처리방침·이용약관·면책 고지) 잔존")
    if '<span class="js-year">2027</span>' not in raw or '© 2026' in raw:
        errors.append(f"{name}: 푸터 연도(js-year 2027 fallback) 오류")
print("모두닷 서비스 드롭다운: 3그룹 9개 · 페이지별 aria-current 확인 · 푸터 표기 통일")

# 보조 글씨 13px 이상 · 모바일 탭 짧은 라벨 확인
m_note = re.search(r'\.note-inline\s*\{[^}]*font-size:\s*([0-9.]+)rem', css, re.S)
if not m_note or float(m_note.group(1)) < 0.82:
    errors.append(f"style.css: .note-inline 글씨가 13px 미만 ({m_note.group(1) if m_note else '?'}rem)")
raw_idx2 = (ROOT / "index.html").read_text(encoding="utf-8")
for label in ("CIDR", "포트·방화벽", "IOC 추출", "인코딩·JWT", "비밀번호"):
    if f'<span class="tool-title">{label}</span>' not in raw_idx2:
        errors.append(f"index.html: 모바일 탭 짧은 라벨 '{label}' 누락")
print("보조 글씨 13px 이상 · 모바일 탭 짧은 라벨 확인")
# 광고 슬롯 사전 예약 · 최종 검토일 통일 · 피싱 진단기 검사
CONTENT_PAGES = ["index.html", "guide-ports.html", "phishing-check.html", "email-header.html", "regex.html", "hash.html"]
POLICY_PAGES = ["about.html", "privacy.html", "terms.html", "404.html"]
for name in CONTENT_PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if raw.count('class="ad-slot"') < 2:
        errors.append(f"{name}: 광고 슬롯(.ad-slot) 2개 이상 기대, 실제 {raw.count('class=\"ad-slot\"')}")
for name in POLICY_PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if 'ad-slot' in raw or 'adsbygoogle.js' in raw:
        # adsbygoogle 스크립트는 정책 페이지에도 있을 수 있으나 ad-slot 컨테이너는 없어야 함
        if 'ad-slot' in raw:
            errors.append(f"{name}: 정책·오류 페이지에 광고 슬롯(.ad-slot)이 남음")
for name in PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if "최종 검토일 2027-01-03" not in raw:
        errors.append(f"{name}: 푸터 '최종 검토일 2027-01-03' 누락")
    if 'href="./phishing-check.html"' not in raw and name != "phishing-check.html":
        errors.append(f"{name}: 피싱 진단기 링크 누락")
for need, label in [
    (".ad-slot:empty { display: none; }", "승인 전 :empty 숨김"),
    (".ad-slot:not(:empty)", "승인 후 슬롯 표시 규칙"),
    ("min-height: 90px;", "승인 후 최소 높이 90px"),
    ('content: "광고";', "상단 '광고' 라벨"),
]:
    if need not in css:
        errors.append(f"style.css: 광고 슬롯 {label} 누락 ({need})")
m_ad_margin = re.search(r'\.ad-slot\s*\{[^}]*margin:\s*([0-9]+)px', css)
if not m_ad_margin or int(m_ad_margin.group(1)) < 24:
    errors.append("style.css: 광고 슬롯 앞뒤 간격 24px 미만")
if ".ad-slot:not(:empty)" in css:
    seg = css[css.index(".ad-slot:not(:empty)"):css.index("::before", css.index(".ad-slot:not(:empty)"))]
    if "min-height: 90px" not in seg or "padding-top" not in seg:
        errors.append("style.css: 광고 슬롯 승인 후 표시 스타일(min-height 90px·라벨 여백) 누락")

if "phishing-check.html" in pages:
    ph = pages["phishing-check.html"]
    ph_raw = (ROOT / "phishing-check.html").read_text(encoding="utf-8")
    ph_text = html_lib.unescape("".join(ph.text) + ph_raw)
    ph_types = []
    ph_faq = []
    for block in ph.jsonld_blocks:
        try:
            data = json.loads(block)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"phishing-check.html: JSON-LD 파싱 실패: {exc}")
            continue
        for node in data.get("@graph", [data]):
            ph_types.append(node.get("@type"))
            if node.get("@type") == "FAQPage":
                ph_faq = node.get("mainEntity", [])
    for need in ("WebApplication", "BreadcrumbList", "FAQPage"):
        if need not in ph_types:
            errors.append(f"phishing-check.html: JSON-LD {need} 누락")
    if len(ph_faq) != 4:
        errors.append(f"phishing-check.html: FAQPage 4문항 기대, 실제 {len(ph_faq)}")
    for q in ph_faq:
        if q.get("name", "") not in ph_text:
            errors.append(f"phishing-check.html: FAQPage 질문이 화면에 없음: {q.get('name')}")
    if len(re.findall(r"<h1[ >]", ph_raw)) != 1:
        errors.append("phishing-check.html: h1 1개 기대")
    for kw in ("피싱", "퓨니코드", "단축 URL", "사칭", "유사 도메인", "계좌 동결", "출석 요구",
               "오늘까지 미납", "원격 앱", "apk", "정적 패턴 기반 참고 판정", "위험 점수",
               "탐지 사유", "행동 가이드", "112", "118", "1332", "공식 대표번호",
               "정상 택배 안내", "검찰/과태료 사칭", "유사 은행 도메인 피싱"):
        if kw not in ph_text:
            errors.append(f"phishing-check.html: 핵심 문구 '{kw}' 누락")
    for need_id in ("phishing-input", "phishing-sample-normal", "phishing-sample-fake", "phishing-sample-bank",
                    "phishing-analyze", "phishing-clear", "phishing-result", "phishing-score", "phishing-level",
                    "phishing-reasons", "phishing-urls", "phishing-highlight", "phishing-copy",
                    "phishing-summary-text", "phishing-guide"):
        if need_id not in ph.id_set:
            errors.append(f"phishing-check.html: 필수 id '{need_id}' 누락")
    if 'data-copy-target="phishing-summary-text"' not in ph_raw:
        errors.append("phishing-check.html: 진단 요약 복사 버튼(data-copy-target) 누락")
    if not (10 <= len(ph.metas.get("description", "")) <= 155):
        errors.append(f"phishing-check.html: meta description 길이 부적절 ({len(ph.metas.get('description', ''))}자)")
    if len(ph.title.strip()) > 70:
        errors.append(f"phishing-check.html: title 너무 김 ({len(ph.title.strip())}자)")
    if 'naver-site-verification' not in ph_raw:
        errors.append("phishing-check.html: naver-site-verification 메타 누락")

if "index.html" in pages and 'href="./phishing-check.html"' not in (ROOT / "index.html").read_text(encoding="utf-8"):
    errors.append("index.html: 피싱 진단기 링크 누락")

ph_js_path = ROOT / "phishing.js"
if not ph_js_path.exists():
    errors.append("phishing.js 없음")
else:
    ph_js = ph_js_path.read_text(encoding="utf-8")
    for pat in [r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"sendBeacon", r"\bWebSocket\b",
                r"\bEventSource\b", r"importScripts", r"\.submit\s*\(", r"window\.open\s*\(",
                r"location\.href\s*=", r"location\.assign", r"location\.replace"]:
        if re.search(pat, ph_js):
            errors.append(f"phishing.js: 외부 전송/링크 이동 호출 패턴 발견: {pat}")
    ext_urls = set(re.findall(r"https?://[a-zA-Z0-9./_-]+", ph_js))
    if ext_urls:
        errors.append(f"phishing.js: 외부 URL 문자열 금지 대상: {sorted(ext_urls)}")

# ---- 신규 3종 페이지(email-header.html / regex.html / hash.html) 검사 ----
NEW_PAGES = ["email-header.html", "regex.html", "hash.html"]
NEW_PAGE_REQUIRED = {
    "email-header.html": ["eh-input", "eh-file", "eh-sample-normal", "eh-sample-bad", "eh-analyze", "eh-clear",
                         "eh-result", "eh-level-text", "eh-auth-spf", "eh-auth-dkim", "eh-auth-dmarc", "eh-summary",
                         "eh-timeline", "eh-timeline-meta", "eh-risks", "eh-copy", "eh-summary-text", "eh-headers",
                         "eh-empty", "eh-error"],
    "regex.html": ["regex-pattern", "regex-text", "regex-replacement", "regex-clear", "regex-error", "regex-empty",
                  "regex-result", "regex-status", "regex-redos", "regex-highlight", "regex-groups",
                  "regex-replace-out", "regex-replace-note"],
    "hash.html": ["hash-text", "hash-panel-text", "hash-panel-file", "hash-tab-text", "hash-tab-file", "hash-file",
                 "hash-drop", "hash-file-info", "hash-sample-match", "hash-sample-mismatch", "hash-clear",
                 "hash-status", "hash-empty", "hash-result", "hash-out-md5", "hash-out-sha1", "hash-out-sha256",
                 "hash-out-sha512", "hash-expected", "hash-verdict", "hash-verdict-title", "hash-verdict-detail",
                 "hash-verdict-algo", "hash-verdict-compare", "hash-verdict-expected", "hash-verdict-actual"],
}
NEW_PAGE_KEYWORDS = {
    "email-header.html": ["이메일 헤더", "SPF", "DKIM", "DMARC", "Received", "Reply-To", "Return-Path",
                         "192.0.2.10", "판정 정보 없음", "RFC 7208", "RFC 6376", "RFC 7489"],
    "regex.html": ["정규식", "플래그", "캡처 그룹", "치환", "ReDoS", "IPv4", "이메일", "URL", "날짜", "전화",
                  "0.4초", "ECMA-262"],
    "hash.html": ["SHA-256", "SHA-512", "SHA-1", "MD5", "무결성", "드래그", "기대 해시값", "FIPS 180-4", "RFC 1321"],
}
for name in NEW_PAGES:
    if name not in pages:
        continue
    pg = pages[name]
    raw = (ROOT / name).read_text(encoding="utf-8")
    txt = html_lib.unescape("".join(pg.text) + raw)
    types = []
    faq = []
    for block in pg.jsonld_blocks:
        try:
            data = json.loads(block)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: JSON-LD 파싱 실패: {exc}")
            continue
        for node in data.get("@graph", [data]):
            types.append(node.get("@type"))
            if node.get("@type") == "FAQPage":
                faq = node.get("mainEntity", [])
    for need in ("WebApplication", "BreadcrumbList", "FAQPage"):
        if need not in types:
            errors.append(f"{name}: JSON-LD {need} 누락")
    if not (4 <= len(faq) <= 5):
        errors.append(f"{name}: FAQPage 4~5문항 기대, 실제 {len(faq)}")
    for q in faq:
        if q.get("name", "") not in txt:
            errors.append(f"{name}: FAQPage 질문이 화면에 없음: {q.get('name')}")
    faq_sec = re.search(r'<section class="section-tight" aria-labelledby="faq-title">.*?</section>', raw, re.S)
    n_summary = len(re.findall(r"<summary>", faq_sec.group(0))) if faq_sec else 0
    if n_summary != len(faq):
        errors.append(f"{name}: 화면 FAQ {len(faq)}개 기대, 실제 {n_summary}")
    if len(re.findall(r"<h1[ >]", raw)) != 1:
        errors.append(f"{name}: h1 1개 기대")
    if not (10 <= len(pg.metas.get("description", "")) <= 155):
        errors.append(f"{name}: meta description 길이 부적절 ({len(pg.metas.get('description', ''))}자)")
    if len(pg.title.strip()) > 70:
        errors.append(f"{name}: title 너무 김 ({len(pg.title.strip())}자)")
    if 'name="google-adsense-account" content="ca-pub-3354868182171200"' not in raw:
        errors.append(f"{name}: google-adsense-account meta 누락")
    for need_id in NEW_PAGE_REQUIRED[name]:
        if need_id not in pg.id_set:
            errors.append(f"{name}: 필수 id '{need_id}' 누락")
    for kw in NEW_PAGE_KEYWORDS[name]:
        if kw not in txt:
            errors.append(f"{name}: 핵심 문구 '{kw}' 누락")
    m_body = re.search(r'<article class="prose">(.*?)</article>', raw, re.S)
    if not m_body:
        errors.append(f"{name}: <article class=\"prose\"> 누락")
    else:
        body_txt = re.sub(r"<[^>]+>", " ", m_body.group(1))
        body_txt = html_lib.unescape(re.sub(r"\s+", " ", body_txt))
        body_nonspace = len(re.sub(r"\s", "", body_txt))
        if body_nonspace < 1500:
            errors.append(f"{name}: 평문 해설 공백 제외 {body_nonspace}자 (1,500자 이상 기대)")
        else:
            print(f"{name} 본문: 공백 제외 {body_nonspace}자 · FAQ {len(faq)}개")
    # 기본 입력칸은 빈 값으로 둔다(placeholder + 예시 버튼만)
    empty_ok = True
    if name == "email-header.html":
        empty_ok = re.search(r'<textarea id="eh-input"[^>]*></textarea>', raw) is not None
    elif name == "regex.html":
        pat_tag = re.search(r'<input type="text" id="regex-pattern"[^>]*>', raw)
        rep_tag = re.search(r'<input type="text" id="regex-replacement"[^>]*>', raw)
        empty_ok = (pat_tag is not None and "value=" not in pat_tag.group(0) and
                    rep_tag is not None and "value=" not in rep_tag.group(0) and
                    re.search(r'<textarea id="regex-text"[^>]*></textarea>', raw) is not None)
    elif name == "hash.html":
        empty_ok = (re.search(r'<textarea id="hash-text"[^>]*></textarea>', raw) is not None and
                    re.search(r'<textarea id="hash-expected"[^>]*></textarea>', raw) is not None)
    if not empty_ok:
        errors.append(f"{name}: 기본 입력칸이 빈 값이 아님(미리 채워진 샘플 금지)")
    if '?v=20' not in raw:
        errors.append(f"{name}: ?v=20 캐시 버전 누락")

# 모든 HTML에 옛 버전(?v=19) 잔재 없음
for name in PAGES:
    raw = (ROOT / name).read_text(encoding="utf-8")
    if "?v=19" in raw:
        errors.append(f"{name}: 옛 캐시 버전(?v=19) 잔재")
# index·phishing-check에서 신규 3종 내부 링크
for name in ("index.html", "phishing-check.html"):
    raw = (ROOT / name).read_text(encoding="utf-8")
    for target in ("email-header.html", "regex.html", "hash.html"):
        if f'href="./{target}"' not in raw:
            errors.append(f"{name}: 신규 도구 링크 누락 {target}")
# 이메일 헤더 ↔ 피싱 진단기 상호 링크
if "email-header.html" in pages:
    if 'href="./phishing-check.html"' not in (ROOT / "email-header.html").read_text(encoding="utf-8"):
        errors.append("email-header.html: phishing-check.html 상호 링크 누락")

# 신규 JS: 외부 전송·링크 이동 호출 금지
NEW_JS = ["email-header.js", "regex-core.js", "regex-worker.js", "regex-tool.js", "hash-tool.js"]
for js_name in NEW_JS:
    js_path = ROOT / js_name
    if not js_path.exists():
        errors.append(f"{js_name} 없음")
        continue
    js_src = js_path.read_text(encoding="utf-8")
    for pat in [r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"sendBeacon", r"\bWebSocket\b", r"\bEventSource\b",
                r"\.submit\s*\(", r"window\.open\s*\(", r"location\.href\s*=", r"location\.assign", r"location\.replace"]:
        if re.search(pat, js_src):
            errors.append(f"{js_name}: 외부 전송/링크 이동 호출 패턴 발견: {pat}")
    ext_js_urls = set(re.findall(r"https?://[a-zA-Z0-9./_-]+", js_src))
    if ext_js_urls:
        errors.append(f"{js_name}: 외부 URL 문자열 금지 대상: {sorted(ext_js_urls)}")
if (ROOT / "regex-worker.js").exists():
    rw_src = (ROOT / "regex-worker.js").read_text(encoding="utf-8")
    if 'importScripts("regex-core.js")' not in rw_src or rw_src.count("importScripts") != 1:
        errors.append("regex-worker.js: 로컬 regex-core.js 1회 importScripts 외 호출 금지")

stale_files = [f.name for f in list(ROOT.glob("*.html")) + list(ROOT.glob("*.css")) + list(ROOT.glob("*.js")) if re.search(r"[A-Za-z0-9._%+-]+@naver\.com", f.read_text(encoding="utf-8"))]
if stale_files:
    errors.append(f"개인 이메일(@naver.com) 남음: {stale_files}")

print(f"검사 페이지: {len(pages)}개 ({', '.join(PAGES)})")
print(f"내부 링크: {sum(len(p.links) for p in pages.values())}개")
print(f"오류: {len(errors)}건 / 경고: {len(warnings)}건")
for w in warnings:
    print("  ⚠", w)
for e in errors:
    print("  ✗", e)
sys.exit(1 if errors else 0)
