/* =========================================================
   피싱 문자·의심 링크 진단기 — 코어 단위 테스트
   실행: python3 tests/run-tests.py  (QuickJS)
         node tests/phishing-tests.js (Node가 있는 환경)
   ========================================================= */
(function (root) {
  "use strict";

  var SAMPLE_NORMAL = "[모두택배] 고객님, 주문하신 상품이 오늘 출발 예정입니다.\n배송 조회: https://www.cjlogistics.com/ko/tool/parcel/tracking\n문의: 1588-1255 (고객센터)";
  var SAMPLE_FAKE = "[서울중앙지방검찰청] 귀하의 계좌가 범죄에 연루되어 계좌 동결 예정입니다.\n오늘까지 과태료 미납금 380,000원을 납부하지 않으면 출석 요구서가 발부됩니다.\n납부 계좌: 110-123-456789\n확인: http://seoul-prosecutor-check.top/pay?id=8821";
  var SAMPLE_BANK = "[KB국민은행] 보안등급 상향이 필요합니다. 오늘 안에 본인확인을 완료하지 않으면 계좌 이용이 정지됩니다.\nhttps://kb-bank-secure.xyz/login\nhttps://xn--kb-3q2b.com/verify";

  function run(Core) {
    var results = { passed: 0, failed: 0, failures: [], total: 0 };

    function check(name, fn) {
      results.total++;
      try { fn(); results.passed++; }
      catch (e) { results.failed++; results.failures.push(name + " → " + (e && e.message ? e.message : String(e))); }
    }
    function ok(cond, msg) { if (!cond) throw new Error(msg || "조건 실패"); }
    function eq(actual, expected, label) {
      if (actual !== expected) throw new Error((label || "") + " 기대 " + JSON.stringify(expected) + ", 실제 " + JSON.stringify(actual));
    }
    function has(arr, v, label) {
      if (arr.indexOf(v) === -1) throw new Error((label || "") + " 배열에 " + JSON.stringify(v) + " 없음: " + JSON.stringify(arr));
    }
    function hasSignal(r, id) {
      var ids = r.signals.map(function (s) { return s.id; });
      has(ids, id, "신호 id");
    }
    function hasFlag(u, key) {
      var keys = (u.flags || []).map(function (f) { return f.key; });
      has(keys, key, "URL 플래그");
    }

    check("빈 입력 처리", function () {
      var r = Core.analyzeText("");
      eq(r.ok, false);
      eq(r.score, 0);
      eq(r.signals.length, 0);
      eq(Core.analyzeText("   \n  ").ok, false);
    });

    check("샘플 1: 정상 택배 안내 → 🟢 낮음", function () {
      var r = Core.analyzeText(SAMPLE_NORMAL);
      ok(r.ok, "ok");
      ok(r.score < 20, "점수 20 미만: " + r.score);
      eq(r.level.key, "low", "신호등");
      eq(r.level.label, "낮음", "라벨");
      eq(r.signals.length, 0, "위험 신호 없음: " + JSON.stringify(r.signals));
      eq(r.urls.length, 1, "URL 1개");
      eq(r.urls[0].host, "www.cjlogistics.com", "호스트");
      ok(r.urls[0].isOfficial, "공식 도메인 인식");
      hasFlag(r.urls[0], "official");
      has(r.phones, "1588-1255", "대표번호 하이라이트");
      ok(r.summary.indexOf("🟢 낮음") !== -1, "요약에 신호등");
    });

    check("샘플 2: 검찰/과태료 사칭 → 🔴 높음", function () {
      var r = Core.analyzeText(SAMPLE_FAKE);
      ok(r.score >= 60, "점수 60 이상: " + r.score);
      eq(r.level.key, "high", "신호등");
      eq(r.level.label, "높음", "라벨");
      hasSignal(r, "keyword-mismatch");
      hasSignal(r, "urgent");
      hasSignal(r, "account");
      hasSignal(r, "url-tld");
      hasSignal(r, "url-http");
      eq(r.urls[0].host, "seoul-prosecutor-check.top", "호스트");
      has(r.accounts, "110-123-456789", "계좌 패턴");
      ok(r.summary.indexOf("정적 패턴 기반 참고 판정") !== -1, "면책 문구");
      ok(r.summary.indexOf("112") !== -1 && r.summary.indexOf("118") !== -1 && r.summary.indexOf("1332") !== -1, "신고 번호");
      ok(r.summary.indexOf("계좌 동결") !== -1, "탐지 문구");
    });

    check("샘플 3: 유사 은행 도메인 피싱 → 🔴 높음", function () {
      var r = Core.analyzeText(SAMPLE_BANK);
      ok(r.score >= 60, "점수 60 이상: " + r.score);
      eq(r.level.key, "high", "신호등");
      hasSignal(r, "url-punycode");
      hasSignal(r, "keyword-mismatch");
      hasSignal(r, "typosquat");
      hasSignal(r, "urgent");
      hasSignal(r, "url-tld");
      var hosts = r.urls.map(function (u) { return u.host; });
      has(hosts, "kb-bank-secure.xyz", "유사 도메인");
      has(hosts, "xn--kb-3q2b.com", "퓨니코드 도메인");
      ok(r.summary.indexOf("퓨니코드") !== -1, "요약에 퓨니코드");
    });

    check("URL 구조 신호: @ 트릭·IP·포트·서브도메인·단축·주의 TLD", function () {
      var r = Core.analyzeText("https://kbstar.com@evil.com:8443/login http://1.2.3.4:8080/x http://a.b.c.kbstar.com.evil.xyz/ bit.ly/abc");
      hasSignal(r, "url-at");
      hasSignal(r, "url-ip");
      hasSignal(r, "url-port");
      hasSignal(r, "url-subdomain");
      hasSignal(r, "url-short");
      hasSignal(r, "url-tld");
      var at = r.urls.filter(function (u) { return u.host === "evil.com"; })[0];
      ok(!!at, "실제 호스트 evil.com");
      ok(at.atTrick, "@ 트릭 표시");
      hasFlag(at, "at");
      hasFlag(at, "port");
      var ip = r.urls.filter(function (u) { return u.host === "1.2.3.4"; })[0];
      ok(!!ip && ip.isIP, "IP 주소 인식");
      hasFlag(ip, "ip");
      var sub = r.urls.filter(function (u) { return u.host === "a.b.c.kbstar.com.evil.xyz"; })[0];
      ok(!!sub && sub.subdomainDepth >= 3, "과도한 서브도메인");
      var shortU = r.urls.filter(function (u) { return u.host === "bit.ly"; })[0];
      ok(!!shortU, "bit.ly 추출");
      hasFlag(shortU, "short");
    });

    check("단축 URL 목록: tinyurl·t.co·me2.do·han.gl·vo.la", function () {
      ["tinyurl.com/abc", "t.co/abc", "me2.do/abc", "han.gl/abc", "vo.la/abc"].forEach(function (u) {
        var r = Core.analyzeText("확인 https://" + u);
        ok(r.urls.length === 1 && r.urls[0].flags.some(function (f) { return f.key === "short"; }), u + " 단축 URL 탐지");
      });
    });

    check("사칭 키워드 vs 공식 도메인: 기관·은행 그룹", function () {
      var cases = [
        "[검찰청] http://seoul-check.xyz/",
        "[경찰청] http://police-check.xyz/",
        "[국세청] http://nts-check.xyz/",
        "[과태료] http://fine-check.xyz/",
        "[국민건강보험] http://nhis-check.xyz/",
        "[택배] http://parcel-check.xyz/",
        "[KB국민은행] http://kb-check.xyz/",
        "[신한은행] http://shinhan-check.xyz/",
        "[우리은행] http://woori-check.xyz/",
        "[하나은행] http://hana-check.xyz/",
        "[카카오뱅크] http://kakao-check.xyz/"
      ];
      cases.forEach(function (c) {
        var r = Core.analyzeText(c);
        ok(r.signals.some(function (s) { return s.id === "keyword-mismatch"; }), c + " → 불일치 탐지");
      });
      // 공식 도메인은 불일치 아님
      var good1 = Core.analyzeText("[경찰청] https://www.police.go.kr/notice");
      ok(!good1.signals.some(function (s) { return s.id === "keyword-mismatch"; }), "police.go.kr 공식 인식");
      var good2 = Core.analyzeText("[국민은행] https://www.kbstar.com/");
      ok(!good2.signals.some(function (s) { return s.id === "keyword-mismatch"; }), "kbstar.com 공식 인식");
      var good3 = Core.analyzeText("[국민건강보험] https://www.nhis.or.kr/");
      ok(!good3.signals.some(function (s) { return s.id === "keyword-mismatch"; }), "nhis.or.kr 공식 인식");
    });

    check("긴급 압박 문구·apk·원격 앱 설치 탐지", function () {
      var r = Core.analyzeText("계좌 동결 예정입니다. 출석 요구서를 확인하세요. 오늘까지 미납금을 납부하고 원격 앱 설치 후 apk 파일을 실행하세요.");
      hasSignal(r, "urgent");
      hasSignal(r, "app-install");
      var urgent = r.signals.filter(function (s) { return s.id === "urgent"; })[0];
      ok(urgent.detail.indexOf("계좌 동결") !== -1 && urgent.detail.indexOf("출석 요구") !== -1 &&
         urgent.detail.indexOf("오늘까지 미납") !== -1, "압박 문구 목록");
      ok(r.score >= 60, "높음 점수: " + r.score);
    });

    check("유사 도메인(typosquatting) 탐지 및 공식 도메인 제외", function () {
      var r = Core.analyzeText("https://sh1nhan.com https://kb-bank-secure.xyz https://shinhan-secure.xyz https://www.shinhan.com");
      var typo = r.urls.filter(function (u) { return !!u.typosquat; }).map(function (u) { return u.host; });
      has(typo, "sh1nhan.com", "철자 유사");
      has(typo, "kb-bank-secure.xyz", "브랜드명 포함");
      has(typo, "shinhan-secure.xyz", "브랜드명 포함 2");
      var official = r.urls.filter(function (u) { return u.host === "www.shinhan.com"; })[0];
      ok(!!official && !official.typosquat && official.isOfficial, "공식 도메인은 유사 도메인 아님");
    });

    check("전화번호·계좌 패턴 하이라이트", function () {
      var r = Core.analyzeText("연락처 010-1234-5678 / 02-123-4567 / 1588-1255\n납부 계좌 110-123-456789");
      has(r.phones, "010-1234-5678", "휴대폰");
      has(r.phones, "02-123-4567", "지역번호");
      has(r.phones, "1588-1255", "대표번호");
      has(r.accounts, "110-123-456789", "계좌번호");
      var types = r.highlights.map(function (h) { return h.type; });
      has(types, "phone", "하이라이트 전화");
      has(types, "account", "하이라이트 계좌");
      ok(r.notes.join(" ").indexOf("공식 대표번호") !== -1, "공식 대표번호 확인 안내");
    });

    check("디펜그(hxxp·[.]) URL 복원 분석", function () {
      var r = Core.analyzeText("확인 hxxp://evil[.]xyz/login");
      eq(r.urls.length, 1, "디펜그 URL 추출");
      eq(r.urls[0].host, "evil.xyz", "호스트");
      hasFlag(r.urls[0], "tld");
    });

    check("신호등 경계: 0~19 낮음 / 20~59 주의 / 60~100 높음", function () {
      eq(Core.levelFromScore(0).key, "low");
      eq(Core.levelFromScore(19).key, "low");
      eq(Core.levelFromScore(20).key, "caution");
      eq(Core.levelFromScore(59).key, "caution");
      eq(Core.levelFromScore(60).key, "high");
      eq(Core.levelFromScore(100).key, "high");
      eq(Core.levelFromScore(19).emoji, "🟢");
      eq(Core.levelFromScore(20).emoji, "🟡");
      eq(Core.levelFromScore(60).emoji, "🔴");
    });

    check("점수 상한 100 · 결과 요약 형식", function () {
      var r = Core.analyzeText("http://1.2.3.4:8080/a hxxp://xn--abc.com 계좌 동결 출석 요구 오늘까지 미납 apk 원격 앱 설치 110-123-456789");
      ok(r.score <= 100, "100 이하: " + r.score);
      eq(r.score, 100, "상한 100");
      ok(r.summary.indexOf("[모두닷 피싱 문자·링크 진단 결과]") === 0, "요약 헤더");
      ok(r.summary.indexOf("[탐지 사유]") !== -1 && r.summary.indexOf("[행동 가이드]") !== -1, "요약 섹션");
    });

    check("URL 추출: 이메일·일반 문장 오추출 방지", function () {
      var r = Core.analyzeText("문의는 help@example.com 으로 주세요. 버전 1.2.3 파일 index.html");
      eq(r.urls.length, 0, "이메일·버전·파일명은 URL 아님: " + JSON.stringify(r.urls.map(function (u) { return u.host; })));
    });

    return results;
  }

  root.__runPhishingTests = run;

  if (typeof module !== "undefined" && module.exports && typeof require === "function") {
    if (require.main === module) {
      var Core = require("../phishing.js");
      var res = run(Core);
      console.log("통과 " + res.passed + "건 / 전체 " + res.total + "건 (실패 " + res.failed + "건)");
      res.failures.forEach(function (f) { console.log("  ✗ " + f); });
      process.exit(res.failed ? 1 : 0);
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
