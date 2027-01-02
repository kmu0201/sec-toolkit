/* =========================================================
   정규식 테스터 + 치환기 — 코어 단위 테스트
   실행: python3 tests/run-tests.py  (QuickJS)
   ========================================================= */
(function (root) {
  "use strict";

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
    function preset(id) { var p = Core.presetById(id); ok(p, "프리셋 " + id); return p; }

    check("패턴 검증: 빈 패턴·길이 제한", function () {
      eq(Core.validatePattern("").ok, false);
      eq(Core.validatePattern("a".repeat(301)).ok, false);
      eq(Core.validatePattern("a".repeat(300)).ok, true);
      ok(Core.validatePattern("a".repeat(301)).error.indexOf("300") !== -1, "길이 안내 문구");
    });

    check("플래그 정리: 허용된 g/i/m/s만", function () {
      eq(Core.normalizeFlags("gimsxG"), "gims");
      eq(Core.normalizeFlags("iug"), "gi");
      eq(Core.normalizeFlags(""), "");
    });

    check("정규식 문법 오류 안내", function () {
      var r = Core.runRegex("(", "g", "abc");
      eq(r.ok, false);
      ok(r.error.indexOf("정규식 문법 오류") !== -1, "오류 문구: " + r.error);
    });

    check("프리셋 IPv4: 문서용 IP 3개만 일치(999.1.1.1 제외)", function () {
      var p = preset("ipv4");
      var r = Core.runRegex(p.pattern, "g", p.sample);
      ok(r.ok, "ok");
      var vals = r.matches.map(function (m) { return m.match; });
      eq(vals.length, 3, "일치 수: " + JSON.stringify(vals));
      eq(vals[0], "192.0.2.10");
      eq(vals[1], "198.51.100.7");
      eq(vals[2], "203.0.113.254");
    });

    check("프리셋 날짜: 캡처 그룹 3개(년·월·일)", function () {
      var p = preset("date");
      var r = Core.runRegex(p.pattern, "g", p.sample);
      eq(r.matches.length, 2, "날짜 2개");
      var g = r.matches[0].groups.map(function (x) { return x.value; });
      eq(g.join("|"), "2027|01|03", "그룹 값");
      eq(r.matches[0].match, "2027-01-03");
    });

    check("프리셋 이메일·URL", function () {
      var e = preset("email");
      var re = Core.runRegex(e.pattern, "g", e.sample);
      eq(re.matches.length, 2);
      eq(re.matches[0].match, "hong.gildong@example.com");
      var u = preset("url");
      var ru = Core.runRegex(u.pattern, "g", u.sample);
      eq(ru.matches.length, 1);
      eq(ru.matches[0].match, "https://example.com/notice?id=12&page=2");
    });

    check("프리셋 전화: 그룹 치환으로 하이픈 정리", function () {
      var p = preset("phone");
      var r = Core.replaceText(p.pattern, "g", "01012345678 / 010-1234-5678", "$1-$2-$3");
      ok(r.ok, "ok");
      eq(r.result, "010-1234-5678 / 010-1234-5678");
    });

    check("i 플래그 유무에 따른 대소문자 구분", function () {
      eq(Core.runRegex("abc", "g", "ABC DEF").matches.length, 0);
      eq(Core.runRegex("abc", "gi", "ABC abc").matches.length, 2);
    });

    check("g 플래그가 없으면 첫 일치만", function () {
      var r = Core.runRegex("a", "", "aaa");
      eq(r.matches.length, 1);
      var rep = Core.replaceText("a", "", "aaa", "b");
      eq(rep.result, "baa");
    });

    check("빈 문자열 일치(a*)에서 무한 반복 없음", function () {
      var r = Core.runRegex("a*", "g", "ba");
      eq(r.matches.length, 3, "['', 'a', '']");
      eq(r.matches[1].match, "a");
    });

    check("치환 결과와 그룹 참조($1)", function () {
      var p = preset("date");
      var r = Core.replaceText(p.pattern, "g", "기간: 2027-01-03 ~ 2027-02-28", "$1. $2. $3.");
      eq(r.result, "기간: 2027. 01. 03. ~ 2027. 02. 28.");
      var r2 = Core.replaceText("(\\w+)@(\\w+)", "g", "a@b c@d", "$2:$1");
      eq(r2.result, "b:a d:c");
    });

    check("중첩 수량자(ReDoS) 경고 탐지", function () {
      eq(Core.detectRedos("(a+)+$"), true);
      eq(Core.detectRedos("(.*)*"), true);
      eq(Core.detectRedos("\\d+"), false);
      eq(Core.detectRedos("^[a-z]+@[a-z]+$"), false);
      ok(Core.runRegex("(a+)+b", "g", "aaab").redos, "runRegex에도 경고 플래그");
    });

    check("하이라이트 HTML 이스케이프", function () {
      var r = Core.runRegex("x", "g", "<b>x</b>");
      var html = Core.highlightMatches("<b>x</b>", r.matches);
      eq(html, "&lt;b&gt;<mark class=\"rx-match\">x</mark>&lt;/b&gt;");
    });

    check("일치 최대 1,000건 제한(truncated)", function () {
      var text = new Array(1502).join("a");
      var r = Core.runRegex(".", "g", text);
      ok(r.ok, "ok");
      eq(r.matches.length, Core.MAX_MATCHES, "상한 1000");
      eq(r.truncated, true);
    });

    check("테스트 문자열 20,000자 제한", function () {
      var big = new Array(20002).join("a");
      var r = Core.runRegex("a", "g", big);
      eq(r.ok, false);
      ok(r.error.indexOf("20,000") !== -1, "길이 안내");
      eq(Core.replaceText("a", "g", big, "b").ok, false);
    });

    check("프리셋 5종 구성", function () {
      eq(Core.PRESETS.length, 5);
      var ids = Core.PRESETS.map(function (p) { return p.id; }).join(",");
      eq(ids, "ipv4,email,url,date,phone");
    });

    return results;
  }

  root.__runRegexToolTests = run;

  if (typeof module !== "undefined" && module.exports && typeof require === "function") {
    if (require.main === module) {
      var Core = require("../regex-core.js");
      var res = run(Core);
      console.log("통과 " + res.passed + "건 / 전체 " + res.total + "건 (실패 " + res.failed + "건)");
      res.failures.forEach(function (f) { console.log("  ✗ " + f); });
      process.exit(res.failed ? 1 : 0);
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
