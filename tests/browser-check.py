#!/usr/bin/env python3
"""Playwright(헤드리스 Chromium)로 실제 브라우저 렌더링·상호작용·콘솔 오류를 검증한다.
사용:
  cd sec-toolkit && python3 -m http.server 8765 --bind 127.0.0.1 &
  PLAYWRIGHT_BROWSERS_PATH=/workspace/.cache/ms-playwright python3 tests/browser-check.py
"""
import os
import pathlib
import re
import sys
import time
import urllib.parse

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = os.environ.get("SEC_TOOLKIT_URL", "http://127.0.0.1:8765")
SHOTS = pathlib.Path("/workspace/browser")
SHOTS.mkdir(exist_ok=True)

errors = []
console_errors = []
blocked_external = []
checks = 0


def check(cond, label):
    global checks
    checks += 1
    if not cond:
        errors.append(label)
        print("  ✗", label)
    else:
        print("  ✓", label)


def make_router(base):
    def route(r):
        url = r.request.url
        if url.startswith(base):
            r.continue_()
        else:
            blocked_external.append(url)
            r.abort()
    return route


def attach(page, tag):
    def on_console(msg):
        if msg.type != "error":
            return
        # 외부(광고) 요청은 테스트에서 차단하므로 그로 인한 네트워크 오류만 무시
        if "ERR_FAILED" in msg.text or "ERR_ABORTED" in msg.text or "ERR_BLOCKED_BY_CLIENT" in msg.text:
            return
        console_errors.append(f"[{tag}] console.{msg.type}: {msg.text}")
    page.on("console", on_console)
    page.on("pageerror", lambda exc: console_errors.append(f"[{tag}] pageerror: {exc}"))
    page.route("**/*", make_router(BASE))


def adsense_infos(page):
    return page.evaluate("""() => Array.from(document.querySelectorAll('script[src*="adsbygoogle.js"]')).map(s => ({src: s.src, async: s.async, cross: s.crossOrigin}))""")


def faq_ld_names(page):
    return page.evaluate("""() => {
      const out = [];
      document.querySelectorAll('script[type="application/ld+json"]').forEach(s => {
        try {
          const d = JSON.parse(s.textContent);
          (d['@graph'] || [d]).forEach(g => { if (g['@type'] === 'FAQPage') (g.mainEntity || []).forEach(q => out.push(q.name)); });
        } catch (e) {}
      });
      return out;
    }""")


def wait_text(page, selector, needle, timeout_ms=4000):
    """CSP(unsafe-eval 없음) 때문에 wait_for_function 문자열 평가가 막히므로 직접 폴링한다."""
    elapsed = 0
    while elapsed < timeout_ms:
        try:
            text = page.locator(selector).inner_text()
        except Exception:  # noqa: BLE001
            text = ""
        if needle in text:
            return True
        page.wait_for_timeout(80)
        elapsed += 80
    return False


def wait_attr(page, selector, attr, value, timeout_ms=4000):
    elapsed = 0
    while elapsed < timeout_ms:
        try:
            got = page.locator(selector).get_attribute(attr)
        except Exception:  # noqa: BLE001
            got = None
        if got == value:
            return True
        page.wait_for_timeout(80)
        elapsed += 80
    return False


SMALL_TEXT_JS = r'''() => {
  const main = document.querySelector('main') || document.body;
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const skip = new Set(['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','SVG','CANVAS','OPTION','TITLE']);
  let total = 0, small = 0;
  const w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = w.nextNode())) {
    const t = norm(n.nodeValue); if (!t) continue;
    const p = n.parentElement; if (!p || skip.has(p.tagName)) continue;
    const cs = getComputedStyle(p);
    if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) continue;
    const d = p.closest('details');
    if (d && !d.open && !p.closest('summary')) continue;
    if (p.closest('[hidden], [aria-hidden="true"]')) continue;
    const r = p.getBoundingClientRect(); if (r.width === 0 || r.height === 0) continue;
    total += t.length;
    if (parseFloat(cs.fontSize) < 13) small += t.length;
  }
  return { total, small, pct: +(small / (total || 1) * 100).toFixed(1) };
}'''


def run():
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, locale="ko-KR")
        page = ctx.new_page()
        attach(page, "index")
        page.goto(f"{BASE}/index.html", wait_until="load")

        print("== 1. 첫 화면 ==")
        check("네트워크·보안 도구" in page.title(), "title에 사이트명 포함")
        ads = adsense_infos(page)
        check(len(ads) == 1 and "ca-pub-3354868182171200" in ads[0]["src"] and ads[0]["async"] and ads[0]["cross"] == "anonymous",
              f"활성 AdSense 스크립트(ca-pub-3354868182171200·async·anonymous) ({ads})")
        faq_names = faq_ld_names(page)
        check(len(faq_names) == 4, f"index FAQPage JSON-LD 4문항 ({len(faq_names)})")
        check(page.locator(".faq details").count() == 4, "index 화면 FAQ 4개")
        check(page.locator(".faq details.faq-more").count() == 0, "index FAQ는 이미 4개(4~5개 기준 충족, 더보기 불필요)")
        check(page.locator('a[href="./guide-ports.html"]').count() >= 1, "index에서 실전 가이드로 링크")
        check(page.locator('a[href="./phishing-check.html"]').count() >= 1, "index에서 피싱 진단기로 링크")
        check(page.locator('a[href="./email-header.html"]').count() >= 1, "index에서 이메일 헤더 분석기로 링크")
        check(page.locator('a[href="./regex.html"]').count() >= 1, "index에서 정규식 테스터로 링크")
        check(page.locator('a[href="./hash.html"]').count() >= 1, "index에서 해시 비교기로 링크")
        check(page.locator(".ad-slot").count() == 2 and page.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "index 승인 전 빈 광고 슬롯 2개 완전 숨김")
        check(page.locator(".tool-tab").count() == 5, "도구 탭 5개")
        check(page.locator(".tool-tab .tool-title").all_inner_texts() == ["CIDR", "포트·방화벽", "IOC 추출", "인코딩·JWT", "비밀번호"],
              "도구 탭 짧은 라벨 5개")
        check(page.locator("#modudot-menu-life .modudot-menu-title").all_text_contents() == ["💰 생활·금융", "📁 문서·이미지", "💼 비즈니스"], "모두닷 서비스 3그룹 제목")
        check(page.locator("#modudot-menu-life a").all_text_contents() == ["생활·금융 계산기", "계약·서류 점검", "오늘 환율", "이미지 편집기", "PDF 생성·편집기", "엑셀·CSV 변환기", "QR 생성기", "SEO·마케팅 도구", "네트워크·보안 도구"], "모두닷 서비스 9개 순서")
        check(page.locator("#modudot-menu-life a").evaluate_all("els => els.map(e => e.getAttribute('href'))") == ["https://calculator.modudot.com/", "https://doccheck.modudot.com/", "https://exchange.modudot.com/", "https://imagetool.modudot.com/", "https://pdftool.modudot.com/", "https://sheettool.modudot.com/", "https://qrtool.modudot.com/", "https://seotool.modudot.com/", "https://networktool.modudot.com/"], "모두닷 서비스 링크 9개(네트워크·보안 도구 맨 끝)")
        check(page.locator('#modudot-menu-life a[aria-current="page"]').text_content() == "네트워크·보안 도구", "현재 페이지 네트워크·보안 도구 표시")
        hdr = page.evaluate("""() => {
            const h = document.querySelector('.site-header');
            const cs = getComputedStyle(h);
            const r = h.getBoundingClientRect();
            const nav = document.querySelector('.site-nav');
            const seq = [];
            Array.from(nav.children).forEach(el => {
                if (el.classList.contains('pwa-install-btn')) seq.push('설치');
                else if (el.classList.contains('nav-tools')) seq.push('전체 도구');
                else if (el.classList.contains('nav-link')) seq.push(el.textContent.trim());
            });
            const links = Array.from(nav.querySelectorAll('a.nav-link'));
            return {
                height: Math.round(r.height), bg: cs.backgroundColor, blur: cs.backdropFilter || cs.webkitBackdropFilter,
                border: cs.borderBottomWidth + ' ' + cs.borderBottomColor, seq,
                brand: document.querySelector('header .brand').getAttribute('href'),
                brandText: document.querySelector('header .brand').innerText.replace(/\s+/g, ''),
                guideHref: links[0] ? links[0].getAttribute('href') : '', aboutHref: links[1] ? links[1].getAttribute('href') : '',
                installHref: document.querySelector('header .pwa-install-btn').getAttribute('href'),
                installVisible: document.querySelector('header .pwa-install-btn').offsetParent !== null,
                installBox: (() => { const b = document.querySelector('header .pwa-install-btn').getBoundingClientRect(); return [Math.round(b.width), Math.round(b.height)]; })(),
                oldInstallBtn: !!document.getElementById('pwaInstallBtn') || !!document.getElementById('pwaInstallTip'),
                modudotBar: !!document.querySelector('.modudot-bar'),
                themeBtn: !!document.querySelector('header .theme-toggle'),
                oneLine: Array.from(nav.children).filter(e => e.offsetParent !== null).every(e => { const b = e.getBoundingClientRect(); return Math.abs((b.top + b.height / 2) - (r.top + r.height / 2)) < 2; }),
            };
        }""")
        check(hdr["height"] <= 61 and hdr["oneLine"] and not hdr["modudotBar"], f"데스크톱 헤더 1줄 60px ({hdr['height']}) · 옛 2단 바 없음")
        check(hdr["bg"] == "rgba(11, 37, 69, 0.92)" and "blur(14px)" in hdr["blur"] and hdr["border"].startswith("1px"), f"유리 네이비 헤더 토큰 {hdr['bg']} · {hdr['blur']} · {hdr['border']}")
        check(hdr["seq"] == ["설치", "전체 도구", "가이드", "소개"] and hdr["themeBtn"], f"헤더 순서 설치 → 전체 도구 ▾ → 가이드 → 소개 · 테마 토글 {hdr['seq']}")
        check(hdr["brand"] == "https://modudot.com/" and hdr["brandText"] == "m모두닷" and hdr["guideHref"] == "./guide-ports.html" and hdr["aboutHref"] == "https://modudot.com/about", "헤더 브랜드 m 모두닷·가이드·소개 링크")
        check(hdr["installHref"] == "https://modudot.com/install" and hdr["installVisible"] and not hdr["oldInstallBtn"] and hdr["installBox"][1] == 32,
              f"항상 보이는 설치 링크 → https://modudot.com/install 32px {hdr['installBox']} (옛 숨김 버튼 잔존 {hdr['oldInstallBtn']})")
        toggle = page.locator(".nav-tools > summary")
        toggle.click()
        check(page.locator("#modudot-menu-life").is_visible() and page.locator("#modudot-menu-life a:visible").count() == 9, "모두닷 서비스 드롭다운 열림·9개 표시")
        mg = page.evaluate("""() => { const m=document.getElementById('modudot-menu-life'); const r=m.getBoundingClientRect(); return {oneLine: Array.from(m.querySelectorAll('a')).every(a=>{const b=a.getBoundingClientRect(); const lh=parseFloat(getComputedStyle(a).lineHeight)||20; return b.height<=lh*1.8+14;}), noClip: m.scrollHeight<=m.clientHeight+1, fitsX: r.left>=-1 && r.right<=innerWidth+1}; }""")
        check(mg["oneLine"] and mg["noClip"] and mg["fitsX"], f"모두닷 서비스 드롭다운 한 줄·잘림 없음·화면 안 {mg}")
        page.keyboard.press("Escape")
        check(not page.locator("#modudot-menu-life").is_visible(), "Escape로 드롭다운 닫힘")
        check(not re.search(r"[A-Za-z0-9._%+-]+@naver\.com", page.content()), "개인 이메일(@naver.com) 0건")
        check(page.locator(".tool-panel:visible").count() == 1, "첫 화면에 패널 1개만 표시(CIDR)")
        check(page.locator("#panel-cidr").is_visible(), "CIDR 패널 표시")
        check(page.input_value("#cidr-input") == "", "CIDR 입력칸 기본 공백 (샘플 IP/CIDR 미리 채움 없음)")
        check(page.locator("#cidr-input").get_attribute("placeholder") == "예: 192.168.10.25/24 또는 10.0.0.5", "CIDR placeholder 유지")
        check(page.locator("#cidr-empty").is_visible() and "IP 주소나 CIDR 표기" in page.locator("#cidr-empty").inner_text(),
              f"빈 CIDR 입력칸 안내 문구 {page.locator('#cidr-empty').inner_text()[:24]!r}")
        check(not page.locator("#cidr-result").is_visible() and page.locator("#cidr-error").inner_text().strip() == ""
              and page.evaluate("() => document.documentElement.dataset.cidrState") == "empty", "빈 상태: 결과 숨김·오류 메시지 없음")
        check("NaN" not in page.locator("#panel-cidr").inner_text() and "undefined" not in page.locator("#panel-cidr").inner_text(), "빈 상태 NaN·undefined 없음")
        # IP 없이 프리픽스 프리셋만 누르면 예시 IP를 임의로 채우지 않는다
        page.click('.preset-btn[data-prefix="24"]')
        check(page.input_value("#cidr-input") == "" and page.locator("#cidr-empty").is_visible() and "먼저 IP 주소를 입력하면" in page.locator("#toast").inner_text(),
              "IP 없이 프리셋 클릭 → 예시 IP 자동 채움 없이 입력 안내")
        page.fill("#cidr-input", "10.0.0.1/24")
        check(not page.locator("#cidr-empty").is_visible() and page.locator("#cidr-result").is_visible(), "IP 입력 시 안내 숨김·결과 표시")
        check(page.locator("#cidr-network").inner_text() == "10.0.0.0", "입력한 CIDR 네트워크 주소")
        check(page.locator("#cidr-broadcast").inner_text() == "10.0.0.255", "입력한 CIDR 브로드캐스트")
        check(page.locator("#cidr-usable").inner_text() == "254", "입력한 CIDR 가용 IP 254")
        check(page.locator("#cidr-binary-ip .bit").count() == 32, "32비트 이진수 렌더링")
        check(page.locator("#cidr-binary-ip .bit.net").count() == 24, "네트워크 비트 24개")
        page.screenshot(path=str(SHOTS / "sec-toolkit-01-cidr-desktop.png"), full_page=True)

        print("== 2. CIDR 상호작용 ==")
        page.fill("#cidr-input", "10.0.0.1/8")
        check(page.locator("#cidr-network").inner_text() == "10.0.0.0", "10.0.0.1/8 네트워크")
        check(page.locator("#cidr-usable").inner_text() == "16,777,214", "10.0.0.1/8 가용 IP")
        page.click('.preset-btn[data-prefix="30"]')
        check(page.input_value("#cidr-input") == "10.0.0.1/30", "프리셋 /30 적용")
        check("4" in page.locator("#cidr-total").inner_text(), "/30 총 IP 4")
        page.fill("#cidr-input", "256.1.1.1/24")
        check(page.locator("#cidr-error").inner_text() != "", "잘못된 IP 오류 메시지 표시")
        check(not page.locator("#cidr-result").is_visible(), "오류 시 결과 숨김")
        page.fill("#cidr-input", "192.168.1.1/00")
        check(page.locator("#cidr-error").inner_text() != "" and not page.locator("#cidr-result").is_visible(), "CIDR /00 앞자리 0 프리픽스 거부")
        page.fill("#cidr-input", "203.0.113.7/30")
        check(page.locator("#cidr-error").inner_text() == "", "오류로 복귀 시 메시지 제거")
        check("문서" in page.locator("#cidr-kind").inner_text(), "203.0.113.7/30 문서용 대역 분류")
        page.fill("#cidr-input", "192.168.10.25/24")
        page.fill("#cidr-input", "")
        check(page.locator("#cidr-empty").is_visible() and not page.locator("#cidr-result").is_visible() and page.locator("#cidr-error").inner_text() == "",
              "입력을 지우면 다시 빈 상태 안내(오류 아님)")

        print("== 3. 포트·방화벽 탭 ==")
        page.click("#tab-ports")
        check(page.locator("#panel-ports").is_visible(), "포트 패널 표시")
        check(page.locator(".tool-panel:visible").count() == 1, "한 번에 하나의 패널")
        check(page.locator("#port-list .port-item").count() == 60, "포트 60개 렌더링")
        check(page.locator("#port-count-all").inner_text() == "60", "전체 카운트 60")
        page.fill("#port-search", "3389")
        check(page.locator("#port-list .port-item").count() == 1, "3389 검색 결과 1개")
        check("RDP" in page.locator("#port-list .port-item").inner_text(), "3389 → RDP")
        page.fill("#port-search", "redis")
        check("Redis" in page.locator("#port-list").inner_text() or "Redis" in page.locator("#port-list .port-item .svc").first.inner_text(), "redis 검색")
        page.fill("#port-search", "")
        page.click('.port-filters .chip-btn[data-risk="high"]')
        high_n = page.locator("#port-list .port-item").count()
        check(0 < high_n < 60, f"고위험 필터 동작 ({high_n}개)")
        check(page.locator("#port-list .port-item.risk-high").count() == high_n, "고위험 항목만 표시")
        page.click('.port-filters .chip-btn[data-risk="all"]')
        page.click('.quick-chips .chip-btn[data-quick="원격접속"]')
        check("3389" in page.locator("#port-list").inner_text() and "22" in page.locator("#port-list").inner_text(), "빠른 검색 '원격접속'")
        page.fill("#port-search", "zzznomatch")
        check(page.locator("#port-empty").is_visible(), "결과 없음 안내 표시")

        print("== 3-1. 포트 검색 유사어·초성·XSS·반응형 ==")
        def port_nums():
            return page.locator("#port-list .port-num").all_inner_texts()

        page.fill("#port-search", "디비")
        nums = port_nums()
        check(all(n in nums for n in ["1433", "1521", "3306", "5432", "6379", "9200", "27017"]), f"유사어 '디비' → DB 포트 ({len(nums)}개)")
        check(page.locator("#port-search-hint").is_visible() and "데이터베이스" in page.locator("#port-search-hint").inner_text(), "유사어 안내 문구 표시(디비)")
        page.fill("#port-search", "원격")
        nums = port_nums()
        check(all(n in nums for n in ["22", "23", "3389", "5900"]), f"유사어 '원격' → 원격 포트 ({len(nums)}개)")
        page.fill("#port-search", "메일")
        nums = port_nums()
        check(all(n in nums for n in ["25", "110", "143", "465", "587", "993", "995"]), f"유사어 '메일' → 메일 7종 ({len(nums)}개)")
        page.fill("#port-search", "파일공유")
        nums = port_nums()
        check(all(n in nums for n in ["20", "21", "22", "69", "445", "2049"]), f"유사어 '파일공유' → 파일 포트 ({len(nums)}개)")
        page.fill("#port-search", "이메일")
        check(port_nums() == ["25", "110", "143", "465", "587", "993", "995"], "유사어 '이메일' 결과 집합")
        page.fill("#port-search", "ㅇㄱ")
        nums = port_nums()
        check(all(n in nums for n in ["22", "3389", "5900", "5985", "5986"]), f"초성 'ㅇㄱ' → 원격 포트 ({len(nums)}개)")
        check(page.locator("#port-search-hint").is_visible() and "초성" in page.locator("#port-search-hint").inner_text(), "초성 안내 문구 표시")
        page.fill("#port-search", "ㅁㅇ")
        check(port_nums() == ["25", "110", "143", "465", "587", "993", "995"], "초성 'ㅁㅇ' → 메일 7종")
        page.fill("#port-search", "ㅍㅇ")
        nums = port_nums()
        check(all(n in nums for n in ["21", "445", "2049"]), f"초성 'ㅍㅇ' → 파일 포트 ({len(nums)}개)")
        page.fill("#port-search", "3389")
        check(port_nums() == ["3389"] and "RDP" in page.locator("#port-list .port-item").inner_text(), "3389 → RDP 1건")
        page.fill("#port-search", "23")
        check(port_nums() == ["23"], "숫자 23은 Telnet 1건(123·2375 미혼입)")
        page.fill("#port-search", "ssh")
        ssh_nums = port_nums()
        check(ssh_nums and ssh_nums[0] == "22", f"ssh 검색: 서비스명 직접 일치 SSH(22)가 최상단 ({ssh_nums})")
        page.fill("#port-search", "원격 접속")
        won_nums = port_nums()
        check(won_nums and won_nums[-1] == "5672", f"정책 본문만 매칭된 RabbitMQ(5672)가 하단으로 정렬 ({won_nums[-3:]})")
        page.fill("#port-search", "x\"><img src=x onerror=window.__xss=1>")
        check(page.locator("#port-list .port-item").count() == 0, "XSS 입력 시 결과 0")
        check(page.evaluate("typeof window.__xss") == "undefined", "XSS 스크립트 미실행")
        check(page.locator("#port-search-hint img").count() == 0 and page.locator("#port-list img").count() == 0, "HTML 미주입(textContent·escapeHtml)")
        page.fill("#port-search", "<script>window.__xss2=1</script>")
        check(page.evaluate("typeof window.__xss2") == "undefined" and page.locator("#port-list script").count() == 0, "script 태그 미실행")

        print("== 3-1b. 포트 추천 검색어(첫 글자·초성) ==")
        def suggest_texts():
            return page.locator("#port-search-suggest .suggest-chip").all_inner_texts()

        page.fill("#port-search", "ㄷ")
        chips = suggest_texts()
        check(page.locator("#port-search-suggest").is_visible(), "ㄷ 입력 시 추천 검색어 영역 표시")
        check(1 <= len(chips) <= 8, f"ㄷ 추천 칩 최대 8개 ({len(chips)}개)")
        check(all(t in chips for t in ["디비", "데이터베이스", "도메인", "도커"]), f"ㄷ → 디비·데이터베이스·도메인·도커 ({chips})")
        check(page.locator("#port-search-suggest .suggest-label").inner_text() == "추천 검색어", "추천 검색어 라벨 표시")
        page.locator("#port-search-suggest .suggest-chip").filter(has_text=re.compile(r"^데이터베이스$")).click()
        check(page.input_value("#port-search") == "데이터베이스", "칩 클릭 → 검색창에 단어 입력")
        nums = port_nums()
        check(all(n in nums for n in ["1433", "1521", "3306", "5432", "6379", "9200", "27017"]), f"칩 클릭 즉시 필터링(데이터베이스 → DB {len(nums)}개)")
        check(page.locator("#port-search-suggest").is_hidden(), "완전 일치 후보만 남으면 추천 영역 숨김")

        page.fill("#port-search", "원")
        chips = suggest_texts()
        check("원격" in chips and "원격접속" in chips, f"원 → 원격·원격접속 ({chips})")
        page.locator("#port-search-suggest .suggest-chip").filter(has_text=re.compile(r"^원격$")).click()
        nums = port_nums()
        check(page.input_value("#port-search") == "원격" and all(n in nums for n in ["22", "3389", "5900"]), f"원격 칩 클릭 → 원격 포트 ({len(nums)}개)")

        page.fill("#port-search", "ㅇ")
        chips = suggest_texts()
        check(len(chips) == 8, f"ㅇ 초성 추천 8개 제한 ({len(chips)}개)")
        check(all(t in chips for t in ["원격", "아이피", "인증"]), f"ㅇ → 원격·아이피·인증 ({chips})")

        page.fill("#port-search", "s")
        chips = suggest_texts()
        check(all(t in chips for t in ["ssh", "smtp", "smb"]), f"s → ssh·smtp·smb ({chips})")
        page.locator("#port-search-suggest .suggest-chip").filter(has_text=re.compile(r"^ssh$")).click()
        check(page.input_value("#port-search") == "ssh" and "22" in port_nums(), "ssh 칩 클릭 → SSH 22")
        check(page.locator("#port-search-suggest").is_hidden(), "완전 일치 ssh만 남으면 숨김")

        page.fill("#port-search", "3")
        chips = suggest_texts()
        check(all(t in chips for t in ["3389", "3306", "3128"]), f"3 → 3389·3306·3128 ({chips})")
        page.locator("#port-search-suggest .suggest-chip").filter(has_text=re.compile(r"^3389$")).click()
        check(port_nums() == ["3389"] and "RDP" in page.locator("#port-list .port-item").inner_text(), "3389 칩 클릭 → RDP 1건")

        page.fill("#port-search", "")
        check(page.locator("#port-search-suggest").is_hidden() and page.locator("#port-search-suggest .suggest-chip").count() == 0, "빈 입력 시 추천 숨김")
        page.fill("#port-search", "zzznomatch")
        check(page.locator("#port-search-suggest").is_hidden(), "일치 후보 없으면 숨김")
        page.fill("#port-search", "x\"><img src=x onerror=window.__xss3=1>")
        check(page.locator("#port-search-suggest img").count() == 0 and page.locator("#port-search-suggest .suggest-chip").count() == 0, "XSS 입력 시 추천 영역 HTML 미주입")
        check(page.evaluate("typeof window.__xss3") == "undefined", "XSS 입력 추천 영역 스크립트 미실행")
        page.fill("#port-search", "")

        print("== 3-2. 포트 패널 320~1280px 가로 넘침 ==")
        for w in [320, 375, 414, 768, 1024, 1280]:
            page.set_viewport_size({"width": w, "height": 900})
            page.fill("#port-search", "디비")
            page.wait_for_timeout(50)
            overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"포트 패널 가로 넘침 없음 [{w}px] (overflow={overflow})")
            page.fill("#port-search", "ㅇㄱ")
            overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"초성 검색 안내 포함 넘침 없음 [{w}px] (overflow={overflow})")
            page.fill("#port-search", "ㄷ")
            page.wait_for_timeout(50)
            overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1 and page.locator("#port-search-suggest").is_visible(), f"추천 검색어 칩 포함 넘침 없음 [{w}px] (overflow={overflow})")
            page.fill("#port-search", "ㅇ")
            overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"추천 검색어 8개 넘침 없음 [{w}px] (overflow={overflow})")
        page.set_viewport_size({"width": 1280, "height": 900})

        VERIFY = pathlib.Path("/workspace/modudot-verify")
        VERIFY.mkdir(exist_ok=True)
        page.fill("#port-search", "ㄷ")
        page.locator("#panel-ports").scroll_into_view_if_needed()
        page.wait_for_timeout(80)
        page.screenshot(path=str(VERIFY / "sec-toolkit-suggest.png"))
        page.fill("#port-search", "디비")
        page.locator("#panel-ports").scroll_into_view_if_needed()
        page.screenshot(path=str(VERIFY / "sec-toolkit-search.png"))
        page.fill("#port-search", "")
        page.screenshot(path=str(SHOTS / "sec-toolkit-02-ports-desktop.png"), full_page=True)

        print("== 4. IOC 추출 탭 ==")
        page.click("#tab-ioc")
        check(page.locator("#panel-ioc").is_visible(), "IOC 패널 표시")
        page.click("#ioc-sample")
        page.wait_for_timeout(200)
        txt = page.locator("#ioc-results").inner_text()
        check("45.83.12.201" in txt and "10.10.5.21" in txt, "IP 추출")
        check("cdn-update.click" in txt and "suspicious-domain.top" in txt, "도메인 추출")
        check("https://cdn-update.click/payload/stage2.ps1" in txt, "URL 디펜그 복원 추출")
        check("SHA-256" in txt and "MD5" in txt and "SHA-1" in txt, "해시 3종 추출")
        check("공인 3" in page.locator("#ioc-summary").inner_text(), "요약 칩: 공인 3")
        vt_links = page.locator('#ioc-results a.ext-link[href*="virustotal.com"]').count()
        check(vt_links >= 8, f"VirusTotal 링크 생성 ({vt_links}개)")
        check(page.locator('#ioc-results a.ext-link[href*="abuseipdb.com"]').count() == 5, "AbuseIPDB 링크 5개(IP별)")
        hrefs = page.locator('#ioc-results a.ext-link').evaluate_all("els => els.map(e => e.href + '|' + e.target + '|' + e.rel)")
        check(all("noopener" in h for h in hrefs), "외부 링크 rel=noopener")
        page.check("#ioc-public-only")
        page.wait_for_timeout(100)
        check("10.10.5.21" not in page.locator("#ioc-results").inner_text(), "공인 IP만 옵션: 사설 IP 제거")
        check("제외된 IP" in page.locator("#ioc-summary").inner_text(), "제외된 IP 개수 표시")
        page.uncheck("#ioc-public-only")
        page.fill("#ioc-input", "bad_domain.com evil.com")
        page.wait_for_timeout(250)
        dom_hrefs = page.locator('#ioc-results a.ext-link[href*="virustotal.com/gui/domain/"]').evaluate_all("els => els.map(e => e.href)")
        check(any(h.endswith('/evil.com') for h in dom_hrefs) and not any(h.endswith('/domain.com') for h in dom_hrefs),
              f"bad_domain.com → domain.com 부분 추출 안 함: {dom_hrefs}")
        page.click("#ioc-sample")
        page.wait_for_timeout(200)
        page.screenshot(path=str(SHOTS / "sec-toolkit-03-ioc-desktop.png"), full_page=True)

        print("== 5. 인코딩·JWT·해시 탭 ==")
        page.click("#tab-codec")
        check(page.locator("#panel-codec").is_visible(), "코덱 패널 표시")
        page.fill("#b64-plain", "안녕하세요")
        page.click("#b64-encode-btn")
        check(page.input_value("#b64-encoded") == "7JWI64WV7ZWY7IS47JqU", "Base64 한글 인코딩")
        page.click("#b64-decode-btn")
        check(page.input_value("#b64-plain") == "안녕하세요", "Base64 한글 디코딩")
        page.fill("#b64-encoded", "!!!")
        page.click("#b64-decode-btn")
        check(page.locator("#b64-error").inner_text() != "", "Base64 오류 메시지")
        page.fill("#b64-encoded", "YQ!!")
        page.click("#b64-decode-btn")
        err_text = page.locator("#b64-error").inner_text()
        check("알 수 없는 문자" in err_text, f"Base64 YQ!! → 잘못된 문자 오류 ({err_text})")
        check("UTF-8이 아닌" not in err_text, "문자·길이·패딩 오류 문구에 'UTF-8이 아닌 바이너리' 고정 문구 없음")
        page.fill("#b64-encoded", "YWJ!")
        page.click("#b64-decode-btn")
        check("알 수 없는 문자" in page.locator("#b64-error").inner_text(), "Base64 YWJ! → 잘못된 문자 오류")
        page.fill("#url-plain", "검색어=보안 로그&page=1")
        page.click("#url-encode-btn")
        check(page.input_value("#url-encoded") == "%EA%B2%80%EC%83%89%EC%96%B4%3D%EB%B3%B4%EC%95%88%20%EB%A1%9C%EA%B7%B8%26page%3D1", "URL 인코딩")
        page.click("#url-decode-btn")
        check(page.input_value("#url-plain") == "검색어=보안 로그&page=1", "URL 디코딩")
        page.click("#jwt-sample")
        page.wait_for_timeout(250)
        check(page.locator("#jwt-result").is_visible(), "JWT 결과 표시")
        check('"alg": "HS256"' in page.locator("#jwt-header").inner_text(), "JWT 헤더 파싱")
        check("hong.gildong" in page.locator("#jwt-payload").inner_text(), "JWT 페이로드 파싱")
        check("2030-01-01 09:00:00 (KST)" in page.locator("#jwt-claims").inner_text(), "JWT exp KST 변환")
        check("유효" in page.locator("#jwt-claims").inner_text(), "JWT 유효 상태")
        page.fill("#hash-input", "test")
        page.click("#hash-btn")
        page.wait_for_timeout(300)
        check(page.locator("#hash-output").inner_text() == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "SHA-256('test') 일치")
        page.select_option("#hash-algo", "SHA-512")
        page.wait_for_timeout(400)
        check(len(page.locator("#hash-output").inner_text()) == 128, "SHA-512 128자 결과")
        page.select_option("#hash-algo", "SHA-256")
        page.wait_for_timeout(300)
        page.screenshot(path=str(SHOTS / "sec-toolkit-04-codec-desktop.png"), full_page=True)

        print("== 6. 비밀번호 탭 ==")
        page.click("#tab-password")
        check(page.locator("#panel-password").is_visible(), "비밀번호 패널 표시")
        pw1 = page.input_value("#pw-output")
        check(len(pw1) == 16, f"기본 길이 16 ({len(pw1)})")
        page.fill("#pw-length", "24")
        page.dispatch_event("#pw-length", "input")
        check(len(page.input_value("#pw-output")) == 24, "길이 24 반영")
        check(page.locator("#pw-length-val").inner_text() == "24자", "길이 라벨")
        page.check("#pw-no-ambiguous")
        pw = page.input_value("#pw-output")
        check(not any(ch in pw for ch in "0Oo1lI|"), "모호 문자 제외")
        check(page.locator("#pw-meter").get_attribute("data-level") == "5", "강도 미터 레벨 5")
        page.click("#pw-generate")
        check(page.input_value("#pw-output") != pw, "다시 생성 시 다른 값")
        page.fill("#pw-check", "password")
        check(page.locator("#pw-check-grade").inner_text() == "매우 약함", "강도 체크: password → 매우 약함")
        check("흔한" in page.locator("#pw-check-warnings").inner_text(), "흔한 패턴 경고 표시")
        page.fill("#pw-check", "Tr0ub4dor&3xK!")
        check(page.locator("#pw-check-grade").inner_text() == "매우 강함", "강도 체크: 강한 비밀번호")
        page.screenshot(path=str(SHOTS / "sec-toolkit-05-password-desktop.png"), full_page=True)

        print("== 7. 테마 전환·해시 내비게이션 ==")
        before = page.evaluate("document.documentElement.getAttribute('data-theme')")
        check("모두닷 · 네트워크·보안 도구" in page.locator(".footer-bottom").inner_text(), "푸터 브랜드 '모두닷 · 네트워크·보안 도구'")
        check(page.locator('.footer-grid a[href="./privacy.html"]').last.inner_text().strip() == "개인정보 처리방침", "푸터 '개인정보 처리방침' 표기")
        check(page.locator('.footer-grid a[href="./terms.html"]').last.inner_text().strip() == "이용약관", "푸터 '이용약관' 표기")
        check("2027" in page.locator(".footer-bottom .js-year").inner_text(), "푸터 연도 js-year 2027")
        page.click("#theme-toggle")
        after = page.evaluate("document.documentElement.getAttribute('data-theme')")
        check(before != after and after == "dark", "다크 모드 전환")
        page.screenshot(path=str(SHOTS / "sec-toolkit-06-password-dark.png"), full_page=True)
        page.reload(wait_until="load")
        check(page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark", "다크 모드 새로고침 후 유지(localStorage)")
        check(page.locator("#panel-password").is_visible(), "해시(#password) 새로고침 후 해당 탭 유지")
        page.click('.footer-grid a[href="./index.html#ports"]')
        page.wait_for_timeout(150)
        check(page.locator("#panel-ports").is_visible(), "해시 링크(#ports)로 탭 전환")
        page.evaluate("localStorage.removeItem('sec-toolkit-theme')")

        print("== 8. 모바일 뷰포트 ==")
        mobile = ctx.new_page()
        attach(mobile, "mobile")
        mobile.set_viewport_size({"width": 390, "height": 844})
        mobile.goto(f"{BASE}/index.html", wait_until="load")
        for tool in ["cidr", "ports", "ioc", "codec", "password"]:
            mobile.click(f"#tab-{tool}")
            mobile.wait_for_timeout(80)
            overflow = mobile.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"모바일 가로 넘침 없음 [{tool}] (overflow={overflow})")
            small = mobile.evaluate(SMALL_TEXT_JS)
            check(small["pct"] <= 1.0, f"모바일 390px <13px 글자 비율 [{tool}] {small['pct']}% ({small['small']}/{small['total']})")
        mobile.click("#tab-cidr")
        tabs_geom = mobile.evaluate("""() => { const nav=document.querySelector('.tool-tabs'); const tabs=Array.from(document.querySelectorAll('.tool-tab')); return {scrollW: nav.scrollWidth, clientW: nav.clientWidth, h: Math.max(...tabs.map(t=>t.getBoundingClientRect().height)), allInOneRow: new Set(tabs.map(t=>t.offsetTop)).size === 1}; }""")
        check(tabs_geom["allInOneRow"] and tabs_geom["h"] <= 48, f"모바일 390px 도구 탭 5개 한 줄·높이 {tabs_geom['h']}px")
        check(tabs_geom["clientW"] < tabs_geom["scrollW"] <= 620, f"모바일 390px 도구 탭 가로 스크롤 길이 정돈 {tabs_geom['scrollW']}px (≤620)")
        mobile.screenshot(path=str(SHOTS / "sec-toolkit-07-cidr-mobile.png"), full_page=True)
        for w in (320, 390, 1280):
            mobile.set_viewport_size({"width": w, "height": 844})
            mobile.wait_for_timeout(120)
            ov = mobile.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(ov <= 1, f"index 가로 넘침 없음 [{w}px] (overflow={ov})")
        mobile.set_viewport_size({"width": 390, "height": 844})
        mobile.wait_for_timeout(100)
        mhdr = mobile.evaluate("""() => {
            const h = document.querySelector('.site-header'), r = h.getBoundingClientRect(), cs = getComputedStyle(h), nav = document.querySelector('.site-nav');
            const vis = Array.from(nav.children).filter(e => e.offsetParent !== null);
            const mids = vis.map(e => { const b = e.getBoundingClientRect(); return b.top + b.height / 2; });
            return { h: Math.round(r.height), bg: cs.backgroundColor, blur: cs.backdropFilter || cs.webkitBackdropFilter,
                     oneLine: mids.every(v => Math.abs(v - mids[0]) < 3),
                     navLinksHidden: Array.from(document.querySelectorAll('.site-nav a.nav-link')).every(a => a.offsetParent === null),
                     themeHidden: document.getElementById('theme-toggle').offsetParent === null,
                     toggle: document.getElementById('navMobileToggle').offsetParent !== null, sw: h.scrollWidth <= innerWidth + 1 };
        }""")
        check(mhdr["h"] == 55 and mhdr["oneLine"] and mhdr["navLinksHidden"] and mhdr["toggle"] and mhdr["sw"], f"모바일 헤더 1줄 54px({mhdr['h']}px) · 넘침 없음")
        check(mhdr["bg"] == "rgba(11, 37, 69, 0.92)" and "blur(14px)" in mhdr["blur"] and mhdr["themeHidden"], f"모바일 유리 네이비 헤더 · 헤더 테마 버튼 숨김(≡ 시트로 이동) {mhdr['bg']}")
        mobile.click("#navMobileToggle")
        ssheet = mobile.evaluate("""() => { const m = document.getElementById('site-menu'); const r = m.getBoundingClientRect(); return { vis: m.offsetParent !== null, links: m.querySelectorAll('a').length, themeBtn: m.querySelectorAll('.theme-toggle').length, fitsX: r.left >= -1 && r.right <= innerWidth + 1, noClip: m.scrollHeight <= m.clientHeight + 1, aria: document.getElementById('navMobileToggle').getAttribute('aria-expanded') }; }""")
        check(ssheet["vis"] and ssheet["links"] == 13 and ssheet["themeBtn"] == 1 and ssheet["fitsX"] and ssheet["noClip"] and ssheet["aria"] == "true", f"모바일 ≡ 시트 링크 {ssheet['links']}개·테마 버튼 {ssheet['themeBtn']}개·화면 안 {ssheet}")
        mobile.screenshot(path=str(SHOTS / "sec-toolkit-08-mobile-nav.png"))
        mobile.keyboard.press("Escape")
        check(not mobile.locator("#site-menu").is_visible() and mobile.locator("#navMobileToggle").get_attribute("aria-expanded") == "false", "모바일 Escape로 ≡ 시트 닫힘")
        mobile.set_viewport_size({"width": 320, "height": 700})
        mobile.wait_for_timeout(100)
        mobile.click(".nav-tools > summary")
        g320 = mobile.evaluate("""() => { const m=document.getElementById('modudot-menu-life'); const r=m.getBoundingClientRect(); return {left:Math.round(r.left),right:Math.round(r.right),w:innerWidth,vis:r.width>0}; }""")
        check(g320["vis"] and g320["left"] >= -1 and g320["right"] <= g320["w"] + 1, f"320px 드롭다운 화면 안에 맞춤 {g320}")
        mobile.keyboard.press("Escape")
        mobile.set_viewport_size({"width": 390, "height": 844})
        mobile.wait_for_timeout(100)
        mobile.close()

        print("== 9. 보조 페이지 ==")
        for name in ["about.html", "privacy.html", "terms.html", "404.html"]:
            sub = ctx.new_page()
            attach(sub, name)
            sub.goto(f"{BASE}/{name}", wait_until="load")
            check(sub.locator("h1").count() >= 1, f"{name} h1 렌더링")
            if name in ("about.html", "privacy.html", "terms.html"):
                sads = adsense_infos(sub)
                check(len(sads) == 1 and "ca-pub-3354868182171200" in sads[0]["src"], f"{name} 활성 AdSense 스크립트")
                check(sub.locator('a[href^="mailto:contact@modudot.com"]').count() >= 1, f"{name} contact@modudot.com 링크")
            check(sub.locator(".ad-slot").count() == 0, f"{name} 정책·오류 페이지 광고 슬롯 0개")
            check("최종 검토일 2027-01-03" in sub.locator(".footer-bottom").inner_text(), f"{name} 푸터 최종 검토일 2027-01-02")
            sub.close()

        print("== 10. 실전 가이드(guide-ports.html) ==")
        guide = ctx.new_page()
        attach(guide, "guide-ports")
        guide.goto(f"{BASE}/guide-ports.html", wait_until="load")
        check(guide.locator("h1").count() == 1 and "포트" in guide.locator("h1").inner_text(), "가이드 h1 1개")
        check(guide.locator("article.prose details").count() == 4, "가이드 FAQ 4개")
        gfaq = faq_ld_names(guide)
        check(len(gfaq) == 4, f"가이드 FAQPage JSON-LD 4문항 ({len(gfaq)})")
        check(guide.locator('a[href="./index.html#ports"]').count() >= 1, "가이드 → index 포트 검색 CTA")
        gads = adsense_infos(guide)
        check(len(gads) == 1 and "ca-pub-3354868182171200" in gads[0]["src"], "가이드 활성 AdSense 스크립트")
        check(guide.locator('a[href="mailto:contact@modudot.com"]').count() >= 1, "가이드 contact@modudot.com")
        ghdr = guide.evaluate("() => { const cs = getComputedStyle(document.querySelector('.site-header')); const cur = document.querySelector('.site-nav a.nav-link[aria-current=\"page\"]'); return { bg: cs.backgroundColor, cur: cur ? cur.textContent.trim() : '' }; }")
        check(ghdr["bg"] == "rgba(11, 37, 69, 0.92)" and ghdr["cur"] == "가이드", f"가이드: 유리 네이비 헤더 · 현재 메뉴 '가이드' 표시 {ghdr}")
        check(guide.locator("#modudot-menu-life a").count() == 9 and guide.locator("#modudot-menu-life .modudot-menu-group").count() == 3, "가이드 3그룹 9개 메뉴")
        check(guide.locator('header .brand-mark').inner_text() == "m" and guide.locator('header .brand-text').inner_text() == "모두닷", "가이드 헤더 브랜드 m 모두닷")
        check(guide.locator(".ad-slot").count() == 2 and guide.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "가이드 승인 전 빈 광고 슬롯 2개 완전 숨김")
        for w in [320, 375, 414, 768, 1024, 1280]:
            guide.set_viewport_size({"width": w, "height": 900})
            guide.wait_for_timeout(60)
            overflow = guide.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"가이드 가로 넘침 없음 [{w}px] (overflow={overflow})")
        guide.set_viewport_size({"width": 1280, "height": 900})
        guide.screenshot(path=str(SHOTS / "sec-toolkit-09-guide-ports-desktop.png"), full_page=True)
        guide.close()

        print("== 11. 피싱 문자·의심 링크 진단기(phishing-check.html) ==")
        ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=BASE)
        phish = ctx.new_page()
        attach(phish, "phishing")
        phish.goto(f"{BASE}/phishing-check.html", wait_until="load")
        check("피싱" in phish.title(), "피싱 진단기 title")
        check(phish.locator("h1").count() == 1 and "피싱" in phish.locator("h1").inner_text(), "피싱 진단기 h1 1개")
        sample_texts = phish.locator(".phishing-samples button").all_inner_texts()
        check(sample_texts == ["정상 택배 안내", "검찰/과태료 사칭", "유사 은행 도메인 피싱"], f"샘플 버튼 3개 라벨 {sample_texts}")
        check(phish.locator(".ad-slot").count() == 3 and phish.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "피싱 승인 전 빈 광고 슬롯 3개 완전 숨김")
        check("최종 검토일 2027-01-03" in phish.locator(".footer-bottom").inner_text(), "피싱 푸터 최종 검토일 2027-01-02")
        check(phish.locator('a[href="./guide-ports.html"]').count() >= 1 and phish.locator('#modudot-menu-life a[aria-current="page"]').text_content() == "네트워크·보안 도구", "피싱 헤더·메뉴")
        check(phish.locator(".phishing-result").is_hidden(), "입력 전 결과 영역 숨김")
        phish.click("#phishing-sample-normal")
        phish.wait_for_timeout(120)
        check(phish.locator("#phishing-result").is_visible() and phish.locator("#phishing-result").get_attribute("data-level") == "low", "샘플 1 정상 택배 → 결과 표시·data-level low")
        phish_score_normal = int(phish.locator("#phishing-score").inner_text())
        check(phish_score_normal < 20, f"샘플 1 점수 {phish_score_normal} (<20)")
        check("🟢" in phish.locator("#phishing-level").inner_text() and "낮음" in phish.locator("#phishing-level").inner_text(), f"샘플 1 신호등 🟢 낮음 ({phish.locator('#phishing-level').inner_text()})")
        check("감지된 위험 신호가 없습니다" in phish.locator("#phishing-reasons").inner_text(), "샘플 1 탐지 사유 없음 안내")
        check("www.cjlogistics.com" in phish.locator("#phishing-urls").inner_text() and "공식 도메인" in phish.locator("#phishing-urls").inner_text(), "샘플 1 공식 도메인 표시")
        check(phish.locator("#phishing-highlight mark.ph-phone").count() >= 1, "샘플 1 전화번호 하이라이트")
        phish.click("#phishing-sample-fake")
        phish.wait_for_timeout(120)
        check(phish.locator("#phishing-result").get_attribute("data-level") == "high", "샘플 2 검찰/과태료 → data-level high")
        phish_score_fake = int(phish.locator("#phishing-score").inner_text())
        check(phish_score_fake >= 60, f"샘플 2 점수 {phish_score_fake} (>=60)")
        check("🔴" in phish.locator("#phishing-level").inner_text() and "높음" in phish.locator("#phishing-level").inner_text(), f"샘플 2 신호등 🔴 높음 ({phish.locator('#phishing-level').inner_text()})")
        reason_fake = phish.locator("#phishing-reasons").inner_text()
        check("사칭" in reason_fake and "긴급" in reason_fake and "계좌 동결" in reason_fake, "샘플 2 탐지 사유(사칭·긴급·계좌 동결)")
        check("seoul-prosecutor-check.top" in phish.locator("#phishing-urls").inner_text(), "샘플 2 의심 도메인 표시")
        check(phish.locator("#phishing-highlight mark.ph-account").count() >= 1, "샘플 2 계좌 패턴 하이라이트")
        check(phish.locator("#phishing-contact-block").is_visible() and "공식 대표번호" in phish.locator("#phishing-contact-note").inner_text(), "샘플 2 전화·계좌 확인 안내")
        phish.click("#phishing-sample-bank")
        phish.wait_for_timeout(120)
        check(phish.locator("#phishing-result").get_attribute("data-level") == "high", "샘플 3 유사 은행 도메인 → data-level high")
        phish_score_bank = int(phish.locator("#phishing-score").inner_text())
        check(phish_score_bank >= 60, f"샘플 3 점수 {phish_score_bank} (>=60)")
        reason_bank = phish.locator("#phishing-reasons").inner_text()
        check("퓨니코드" in reason_bank and "유사 도메인" in reason_bank and "불일치" in reason_bank, "샘플 3 탐지 사유(퓨니코드·유사 도메인·불일치)")
        urls_bank = phish.locator("#phishing-urls").inner_text()
        check("kb-bank-secure.xyz" in urls_bank and "xn--kb-3q2b.com" in urls_bank, "샘플 3 의심 URL 2개 표시")
        check(phish.locator("#phishing-highlight mark.ph-url").count() >= 2, "샘플 3 URL 하이라이트 2개 이상")
        summary_text = phish.locator("#phishing-summary-text").inner_text()
        check("정적 패턴 기반 참고 판정" in summary_text and "112" in summary_text and "118" in summary_text and "1332" in summary_text, "진단 요약에 면책·신고 번호 포함")
        phish.click("#phishing-copy")
        phish.wait_for_timeout(250)
        try:
            clip = phish.evaluate("navigator.clipboard.readText()")
        except Exception as exc:  # noqa: BLE001
            clip = ""
            print("    clipboard read 예외:", exc)
        check("모두닷 피싱 문자·링크 진단 결과" in clip and "위험 점수" in clip and "112" in clip, f"진단 요약 복사 클립보드 확인 ({len(clip)}자)")
        check(phish.locator("#toast").inner_text() != "" or "복사됨" in phish.locator("#phishing-copy").inner_text(), "복사 완료 피드백")
        for w in [320, 375, 414, 768, 1024, 1280]:
            phish.set_viewport_size({"width": w, "height": 900})
            phish.wait_for_timeout(60)
            overflow = phish.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"피싱 결과 표시 가로 넘침 없음 [{w}px] (overflow={overflow})")
        phish.set_viewport_size({"width": 1280, "height": 900})
        phish.screenshot(path=str(SHOTS / "sec-toolkit-10-phishing-desktop.png"), full_page=True)
        phish.close()

        print("== 12. 피싱 진단기 모바일 390px ==")
        pm = ctx.new_page()
        attach(pm, "phishing-mobile")
        pm.set_viewport_size({"width": 390, "height": 844})
        pm.goto(f"{BASE}/phishing-check.html", wait_until="load")
        overflow = pm.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        check(overflow <= 1, f"피싱 390px 첫 화면 가로 넘침 없음 (overflow={overflow})")
        pm.click("#phishing-sample-bank")
        pm.wait_for_timeout(120)
        overflow = pm.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        check(overflow <= 1, f"피싱 390px 결과 표시 후 가로 넘침 없음 (overflow={overflow})")
        check(pm.locator("#phishing-result").is_visible() and pm.locator("#phishing-copy").is_visible(), "피싱 모바일 결과·복사 버튼 표시")
        pm.screenshot(path=str(SHOTS / "sec-toolkit-11-phishing-mobile.png"), full_page=True)
        pm.close()

        print("== 13. 이메일 헤더 분석기(email-header.html) ==")
        eh = ctx.new_page()
        attach(eh, "email-header")
        eh.goto(f"{BASE}/email-header.html", wait_until="load")
        check("이메일 헤더" in eh.title(), "이메일 헤더 분석기 title")
        check(eh.locator("h1").count() == 1 and "이메일 헤더" in eh.locator("h1").inner_text(), "이메일 헤더 h1 1개")
        check(eh.locator(".ad-slot").count() == 3 and eh.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "이메일 헤더 승인 전 빈 광고 슬롯 3개 완전 숨김")
        check("최종 검토일 2027-01-03" in eh.locator(".footer-bottom").inner_text(), "이메일 헤더 푸터 최종 검토일 2027-01-03")
        check(eh.input_value("#eh-input") == "", "이메일 헤더 입력칸 기본 공백")
        check(eh.locator("#eh-result").is_hidden() and eh.locator("#eh-empty").is_visible() and eh.locator("#eh-error").inner_text().strip() == "", "입력 전 결과 숨김·빈 상태 안내")
        eh.click("#eh-sample-normal")
        eh.wait_for_timeout(150)
        check(eh.locator("#eh-result").is_visible() and eh.locator("#eh-result").get_attribute("data-level") == "low", "정상 샘플 → 결과 표시·data-level low")
        check(eh.locator("#eh-auth-spf").get_attribute("data-tone") == "pass" and "통과" in eh.locator("#eh-auth-spf").inner_text(), f"정상 샘플 SPF 통과 ({eh.locator('#eh-auth-spf').inner_text()!r})")
        check(eh.locator("#eh-auth-dkim").get_attribute("data-tone") == "pass" and "통과" in eh.locator("#eh-auth-dkim").inner_text(), "정상 샘플 DKIM 통과")
        check(eh.locator("#eh-auth-dmarc").get_attribute("data-tone") == "pass" and "통과" in eh.locator("#eh-auth-dmarc").inner_text(), "정상 샘플 DMARC 통과")
        check(eh.locator("#eh-timeline .eh-hop").count() == 2, f"정상 샘플 Received 홉 2개 ({eh.locator('#eh-timeline .eh-hop').count()})")
        check("3초" in eh.locator("#eh-timeline-meta").inner_text(), f"정상 샘플 총 지연 3초 ({eh.locator('#eh-timeline-meta').inner_text()!r})")
        check("192.0.2.25" in eh.locator("#eh-timeline").inner_text() and "192.0.2.10" in eh.locator("#eh-timeline").inner_text(), "정상 샘플 발신 IP 타임라인 표시")
        check("주문 안내" in eh.locator("#eh-summary").inner_text(), f"MIME 인코딩 제목 디코딩 ({eh.locator('#eh-summary').inner_text()[:60]!r})")
        check("위험 포인트가 없습니다" in eh.locator("#eh-risks").inner_text(), "정상 샘플 위험 포인트 없음")
        eh.click("#eh-sample-bad")
        eh.wait_for_timeout(150)
        check(eh.locator("#eh-result").get_attribute("data-level") == "high", "SPF 실패 샘플 → data-level high")
        check(eh.locator("#eh-auth-spf").get_attribute("data-tone") == "fail" and "소프트 실패" in eh.locator("#eh-auth-spf").inner_text(), "SPF 소프트 실패 배지")
        check(eh.locator("#eh-auth-dkim").get_attribute("data-tone") == "none" and "검사 안 됨" in eh.locator("#eh-auth-dkim").inner_text(), "DKIM none 배지")
        check(eh.locator("#eh-auth-dmarc").get_attribute("data-tone") == "fail" and "실패" in eh.locator("#eh-auth-dmarc").inner_text(), "DMARC 실패 배지")
        risk_text = eh.locator("#eh-risks").inner_text()
        check("Reply-To 도메인 불일치" in risk_text and "Return-Path 도메인 불일치" in risk_text and "DMARC 실패" in risk_text, "위험 포인트: Reply-To·Return-Path 불일치·DMARC 실패")
        check("7분 30초" in eh.locator("#eh-timeline-meta").inner_text(), f"총 지연 7분 30초 ({eh.locator('#eh-timeline-meta').inner_text()!r})")
        summary_text = eh.locator("#eh-summary-text").inner_text()
        check("[모두닷 이메일 헤더 분석 요약]" in summary_text and "🔴 높음" in summary_text and "SPF: softfail" in summary_text, "헤더 분석 요약 텍스트")
        eh.click("#eh-copy")
        eh.wait_for_timeout(250)
        try:
            clip = eh.evaluate("navigator.clipboard.readText()")
        except Exception as exc:  # noqa: BLE001
            clip = ""
            print("    clipboard read 예외:", exc)
        check("[모두닷 이메일 헤더 분석 요약]" in clip and "Reply-To" in clip, f"헤더 분석 요약 복사 클립보드 확인 ({len(clip)}자)")
        for w in [320, 375, 414, 768, 1024, 1280]:
            eh.set_viewport_size({"width": w, "height": 900})
            eh.wait_for_timeout(60)
            overflow = eh.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"이메일 헤더 결과 표시 가로 넘침 없음 [{w}px] (overflow={overflow})")
        eh.set_viewport_size({"width": 1280, "height": 900})
        eh.screenshot(path=str(SHOTS / "sec-toolkit-12-email-header-desktop.png"), full_page=True)
        eh.close()

        print("== 14. 정규식 테스터·치환기(regex.html) ==")
        rx = ctx.new_page()
        attach(rx, "regex")
        rx.goto(f"{BASE}/regex.html", wait_until="load")
        check("정규식" in rx.title(), "정규식 테스터 title")
        check(rx.locator("h1").count() == 1 and "정규식" in rx.locator("h1").inner_text(), "정규식 h1 1개")
        check(rx.locator(".ad-slot").count() == 3 and rx.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "정규식 승인 전 빈 광고 슬롯 3개 완전 숨김")
        check(rx.input_value("#regex-pattern") == "" and rx.input_value("#regex-text") == "" and rx.input_value("#regex-replacement") == "", "정규식 입력칸 기본 공백")
        check(rx.locator("#regex-result").is_hidden() and rx.locator("#regex-empty").is_visible(), "입력 전 결과 숨김·빈 상태 안내")
        rx.click('.regex-preset[data-preset="ipv4"]')
        check(wait_text(rx, "#regex-status", "3개 일치"), "IPv4 프리셋 3개 일치 상태 표시")
        check(rx.locator("#regex-highlight mark.rx-match").count() == 3, f"IPv4 프리셋 하이라이트 3개 ({rx.locator('#regex-highlight mark.rx-match').count()})")
        check(rx.locator("#regex-groups tr").count() == 3 and "192.0.2.10" in rx.locator("#regex-groups").inner_text(), "IPv4 캡처 그룹 표 3행")
        check(rx.locator("#regex-replace-out").inner_text().count("[IP]") == 3, "IPv4 치환 미리보기 3개")
        marked = rx.locator("#regex-highlight mark.rx-match").all_inner_texts()
        check(all("999.1.1.1" != m for m in marked) and "999.1.1.1" not in marked, f"잘못된 IP(999.1.1.1)는 일치하지 않음 ({marked})")
        rx.click('.regex-preset[data-preset="date"]')
        check(wait_text(rx, "#regex-status", "2개 일치"), "2개 일치 상태 표시")
        check("2027" in rx.locator("#regex-groups").inner_text() and "01" in rx.locator("#regex-groups").inner_text(), "날짜 캡처 그룹 값 표시")
        check(rx.locator("#regex-replace-out").inner_text().startswith("기간: 2027. 01. 03. ~ 2027. 02. 28."), f"날짜 치환 결과 ($1. $2. $3.) {rx.locator('#regex-replace-out').inner_text()!r}")
        rx.fill("#regex-pattern", "(\\w+)@(\\w+)")
        rx.fill("#regex-text", "a@b c@d")
        rx.fill("#regex-replacement", "$2:$1")
        check(wait_text(rx, "#regex-replace-out", "b:a d:c") and rx.locator("#regex-replace-out").inner_text() == "b:a d:c", f"그룹 치환 $2:$1 결과 ({rx.locator('#regex-replace-out').inner_text()!r})")
        check(rx.locator("#regex-groups tr").count() == 6, f"그룹 2개 x 일치 2건 = 6행 ({rx.locator('#regex-groups tr').count()})")
        rx.fill("#regex-pattern", "ABC")
        rx.fill("#regex-text", "abc ABC")
        rx.fill("#regex-replacement", "X")
        check(wait_text(rx, "#regex-status", "1개 일치"), "i 플래그 없음 → 1개 일치")
        rx.check('input.regex-flag[value="i"]')
        check(wait_text(rx, "#regex-status", "2개 일치"), "i 플래그 켬 → 2개 일치")
        check(rx.locator("#regex-highlight mark.rx-match").count() == 2, "i 플래그 켜면 대소문자 무시 2개")
        rx.uncheck('input.regex-flag[value="i"]')
        rx.fill("#regex-pattern", "(")
        rx.wait_for_timeout(250)
        check("정규식 문법 오류" in rx.locator("#regex-error").inner_text() and rx.locator("#regex-result").is_hidden(), f"문법 오류 안내 ({rx.locator('#regex-error').inner_text()!r})")
        rx.fill("#regex-pattern", "(a+)+b")
        rx.fill("#regex-text", "a" * 30 + "!")
        rx.fill("#regex-replacement", "")
        check(wait_text(rx, "#regex-error", "0.4초", 4000), "ReDoS 패턴 → 0.4초 초과 오류 표시")
        check(rx.locator("#regex-result").is_hidden() and "중단" in rx.locator("#regex-error").inner_text(), "ReDoS 패턴 0.4초 초과 자동 중단")
        rx.fill("#regex-pattern", "<img[^>]*>")
        rx.fill("#regex-text", '<img src=x onerror="window.__rxss=1"> 텍스트')
        check(wait_text(rx, "#regex-status", "1개 일치"), "XSS 입력 → 1개 일치")
        check(rx.evaluate("typeof window.__rxss") == "undefined" and rx.locator("#regex-highlight img").count() == 0, "정규식 결과 HTML 이스케이프(XSS 미실행)")
        rx.click("#regex-clear")
        rx.wait_for_timeout(200)
        check(rx.input_value("#regex-pattern") == "" and rx.input_value("#regex-text") == "" and rx.locator("#regex-result").is_hidden() and rx.locator("#regex-empty").is_visible(), "지우기 → 빈 상태 복귀")
        rx.click('.regex-preset[data-preset="phone"]')
        check(wait_text(rx, "#regex-status", "2개 일치"), "전화 프리셋 2개 일치")
        check(rx.locator("#regex-replace-out").inner_text() == "대표번호 010-1234-5678, 보조 010-9876-5432", "전화 프리셋 치환 결과")
        for w in [320, 375, 414, 768, 1024, 1280]:
            rx.set_viewport_size({"width": w, "height": 900})
            rx.wait_for_timeout(60)
            overflow = rx.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"정규식 결과 표시 가로 넘침 없음 [{w}px] (overflow={overflow})")
        rx.set_viewport_size({"width": 1280, "height": 900})
        rx.screenshot(path=str(SHOTS / "sec-toolkit-13-regex-desktop.png"), full_page=True)
        rx.close()

        print("== 15. 파일·텍스트 해시 & 무결성 비교기(hash.html) ==")
        hs = ctx.new_page()
        attach(hs, "hash")
        hs.goto(f"{BASE}/hash.html", wait_until="load")
        check("해시" in hs.title(), "해시 비교기 title")
        check(hs.locator("h1").count() == 1 and "해시" in hs.locator("h1").inner_text(), "해시 h1 1개")
        check(hs.locator(".ad-slot").count() == 3 and hs.evaluate("Array.from(document.querySelectorAll('.ad-slot')).every(el => getComputedStyle(el).display === 'none' && el.getBoundingClientRect().height === 0)"), "해시 승인 전 빈 광고 슬롯 3개 완전 숨김")
        check(hs.input_value("#hash-text") == "" and hs.input_value("#hash-expected") == "", "해시 입력칸 기본 공백")
        check(hs.locator("#hash-result").is_hidden() and hs.locator("#hash-empty").is_visible(), "입력 전 결과 숨김·빈 상태 안내")
        hs.fill("#hash-text", "test")
        check(wait_text(hs, "#hash-out-sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", 5000) and hs.locator("#hash-out-sha256").inner_text() == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "SHA-256(test) 일치")
        check(hs.locator("#hash-out-md5").inner_text() == "098f6bcd4621d373cade4e832627b4f6", "텍스트 'test' MD5 일치")
        check(hs.locator("#hash-out-sha1").inner_text() == "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "텍스트 'test' SHA-1 일치")
        check(len(hs.locator("#hash-out-sha512").inner_text()) == 128, "텍스트 'test' SHA-512 128자")
        test_sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        hs.fill("#hash-expected", "SHA-256: " + test_sha256.upper())
        check(wait_attr(hs, "#hash-verdict", "data-state", "match"), "기대 해시 → data-state match")
        check("일치" in hs.locator("#hash-verdict-title").inner_text() and "SHA-256" in hs.locator("#hash-verdict-algo").inner_text(), "기대 해시 일치(대문자·접두어 무시) ✅")
        check(hs.locator("#hash-verdict-expected").inner_text() == test_sha256 and hs.locator("#hash-verdict-actual").inner_text() == test_sha256, "기대값·계산값 대조 표시")
        check(hs.locator("#hash-row-sha256.is-match").count() == 1, "일치한 SHA-256 행 강조")
        hs.fill("#hash-expected", "ce06092fb948d9ffac7d1a376e404b26b7575bcc11ee05a4615fef4fec3a308b")
        check(wait_attr(hs, "#hash-verdict", "data-state", "mismatch"), "다른 기대 해시 → data-state mismatch")
        check("불일치" in hs.locator("#hash-verdict-title").inner_text() and "다릅니다" in hs.locator("#hash-verdict-detail").inner_text(), "기대 해시 불일치 ❌")
        hs.fill("#hash-expected", "xyz")
        check(wait_attr(hs, "#hash-verdict", "data-state", "invalid"), "형식 오류 → data-state invalid")
        check("형식 확인" in hs.locator("#hash-verdict-title").inner_text(), "잘못된 해시 형식 안내")
        hs.fill("#hash-expected", "098F6BCD4621D373CADE4E832627B4F6")
        check(wait_attr(hs, "#hash-verdict", "data-state", "match"), "MD5 기대 해시 → data-state match")
        check("MD5" in hs.locator("#hash-verdict-algo").inner_text(), "32자 → MD5 자동 판별")
        hs.click("#hash-sample-match")
        check(wait_attr(hs, "#hash-verdict", "data-state", "match", 5000) and wait_text(hs, "#hash-out-sha256", "2cf24dba", 5000), "예시 일치 → match·SHA-256(hello)")
        check(hs.input_value("#hash-text") == "hello", "예시 넣기(일치): 텍스트 hello")
        hs.click("#hash-sample-mismatch")
        check(wait_attr(hs, "#hash-verdict", "data-state", "mismatch", 5000), "예시 불일치 → data-state mismatch")
        check("불일치" in hs.locator("#hash-verdict-title").inner_text(), "예시 넣기(불일치) → ❌ 불일치")
        tmp_file = pathlib.Path("/tmp/sec-hash-test-file.txt")
        tmp_file.write_bytes(b"modudot hash test file\n")
        hs.click("#hash-tab-file")
        check(hs.locator("#hash-panel-file").is_visible() and hs.locator("#hash-panel-text").is_hidden(), "파일 탭 전환")
        hs.set_input_files("#hash-file", str(tmp_file))
        check(wait_text(hs, "#hash-out-sha256", "bcea2566153df818f81328b501178e375b13a181cc69fd074b3016ebfb06b2dd", 5000) and hs.locator("#hash-out-sha256").inner_text() == "bcea2566153df818f81328b501178e375b13a181cc69fd074b3016ebfb06b2dd", "파일 SHA-256 일치")
        check("sec-hash-test-file.txt" in hs.locator("#hash-file-info").inner_text(), f"파일 정보 표시 ({hs.locator('#hash-file-info').inner_text()!r})")
        check(hs.locator("#hash-out-md5").inner_text() == "d60ed0b90ea1e665386e3b3dace5922b", "파일 MD5 일치")
        hs.fill("#hash-expected", "bcea2566153df818f81328b501178e375b13a181cc69fd074b3016ebfb06b2dd")
        check(wait_attr(hs, "#hash-verdict", "data-state", "match"), "파일 해시 → data-state match")
        check("일치" in hs.locator("#hash-verdict-title").inner_text(), "파일 해시 일치 판정")
        for w in [320, 375, 414, 768, 1024, 1280]:
            hs.set_viewport_size({"width": w, "height": 900})
            hs.wait_for_timeout(60)
            overflow = hs.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(overflow <= 1, f"해시 결과 표시 가로 넘침 없음 [{w}px] (overflow={overflow})")
        hs.set_viewport_size({"width": 1280, "height": 900})
        hs.screenshot(path=str(SHOTS / "sec-toolkit-14-hash-desktop.png"), full_page=True)
        hs.click("#hash-clear")
        hs.wait_for_timeout(150)
        check(hs.input_value("#hash-text") == "" and hs.input_value("#hash-expected") == "" and hs.locator("#hash-result").is_hidden() and hs.locator("#hash-empty").is_visible(), "지우기 → 빈 상태 복귀")
        hs.close()

        print("== 16. 신규 3종 모바일 390px ==")
        nm = ctx.new_page()
        attach(nm, "new-mobile")
        nm.set_viewport_size({"width": 390, "height": 844})
        nm.goto(f"{BASE}/email-header.html", wait_until="load")
        check(nm.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 1, "이메일 헤더 390px 첫 화면 가로 넘침 없음")
        nm.click("#eh-sample-bad")
        nm.wait_for_timeout(200)
        check(nm.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 1 and nm.locator("#eh-result").is_visible(), "이메일 헤더 390px 결과 표시 후 가로 넘침 없음")
        small = nm.evaluate(SMALL_TEXT_JS)
        check(small["pct"] <= 1.0, f"이메일 헤더 390px <13px 글자 비율 {small['pct']}% ({small['small']}/{small['total']})")
        nm.screenshot(path=str(SHOTS / "sec-toolkit-15-email-header-mobile.png"), full_page=True)
        nm.goto(f"{BASE}/regex.html", wait_until="load")
        nm.click('.regex-preset[data-preset="date"]')
        check(wait_text(nm, "#regex-status", "2개 일치"), "모바일 정규식 날짜 프리셋 2개 일치")
        check(nm.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 1, "정규식 390px 결과 표시 후 가로 넘침 없음")
        small = nm.evaluate(SMALL_TEXT_JS)
        check(small["pct"] <= 1.0, f"정규식 390px <13px 글자 비율 {small['pct']}% ({small['small']}/{small['total']})")
        nm.screenshot(path=str(SHOTS / "sec-toolkit-16-regex-mobile.png"), full_page=True)
        nm.goto(f"{BASE}/hash.html", wait_until="load")
        nm.click("#hash-sample-mismatch")
        check(wait_attr(nm, "#hash-verdict", "data-state", "mismatch", 5000), "모바일 해시 불일치 판정")
        check(nm.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 1, "해시 390px 결과 표시 후 가로 넘침 없음")
        small = nm.evaluate(SMALL_TEXT_JS)
        check(small["pct"] <= 1.0, f"해시 390px <13px 글자 비율 {small['pct']}% ({small['small']}/{small['total']})")
        nm.screenshot(path=str(SHOTS / "sec-toolkit-17-hash-mobile.png"), full_page=True)
        nm.close()

        browser.close()

    hosts = sorted(set(urllib.parse.urlparse(u).netloc for u in blocked_external))
    check(all(("googlesyndication.com" in h or h.endswith("google.com") or "doubleclick" in h) for h in hosts),
          f"차단된 외부 요청은 광고 도메인뿐 ({hosts})")
    print(f"  · 차단된 광고 요청 {len(blocked_external)}건: {hosts}")

    print(f"\n브라우저 검증: 통과 {checks - len(errors)}건 / 전체 {checks}건")
    if console_errors:
        print("콘솔 오류:")
        for c in console_errors:
            print("  ", c)
    else:
        print("콘솔 오류: 0건")
    ok = not errors and not console_errors
    print("결과:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
