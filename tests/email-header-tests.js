/* =========================================================
   이메일 헤더 분석기 — 코어 단위 테스트
   실행: python3 tests/run-tests.py  (QuickJS)
   샘플은 모두 example.com / 문서용 IP(RFC 5737)만 사용한다.
   ========================================================= */
(function (root) {
  "use strict";

  var SAMPLE_NORMAL = [
    "Delivered-To: user@example.net",
    "Received: from mx.example.com (mx.example.com [192.0.2.10])",
    "\tby inbox.example.net with ESMTPS id abc123",
    "\tfor <user@example.net>;",
    "\tMon, 04 Jan 2027 10:00:05 +0900",
    "Received: from mail.example.com (mail.example.com [192.0.2.25])",
    "\tby mx.example.com with ESMTPS id def456;",
    "\tMon, 04 Jan 2027 10:00:02 +0900",
    "Authentication-Results: mx.example.com;",
    "\tspf=pass smtp.mailfrom=example.com;",
    "\tdkim=pass header.d=example.com;",
    "\tdmarc=pass header.from=example.com",
    "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1;",
    "\tbh=abc123; b=dummySignatureValue",
    "From: \"Example Shop\" <notice@example.com>",
    "To: user@example.net",
    "Reply-To: notice@example.com",
    "Return-Path: <notice@example.com>",
    "Subject: =?UTF-8?B?7KO866y4IOyViOuCtA==?=",
    "Message-ID: <20270104100002.abc123@example.com>",
    "Date: Mon, 04 Jan 2027 10:00:00 +0900"
  ].join("\n");

  var SAMPLE_BAD = [
    "Delivered-To: user@example.net",
    "Received: from unknown-host (unknown-host [203.0.113.45])",
    "\tby mx.example.net with ESMTP id xyz789",
    "\tfor <user@example.net>;",
    "\tMon, 04 Jan 2027 10:05:40 +0900",
    "Received: from relay.example.org (relay.example.org [198.51.100.7])",
    "\tby mx.example.net with ESMTP id xyz700;",
    "\tMon, 04 Jan 2027 09:58:10 +0900",
    "Authentication-Results: mx.example.net;",
    "\tspf=softfail smtp.mailfrom=example.org;",
    "\tdkim=none;",
    "\tdmarc=fail header.from=example.com",
    "From: \"Example Bank\" <security@example.com>",
    "Reply-To: \"Example Bank\" <helpdesk@example.org>",
    "Return-Path: <bounce@example.org>",
    "Subject: 계정 확인 요청",
    "Message-ID: <98.76.54@example.org>",
    "Date: Mon, 04 Jan 2027 09:58:00 +0900"
  ].join("\n");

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
    function riskTitles(r) { return r.risks.map(function (x) { return x.title; }); }
    function hasRisk(r, title) {
      if (riskTitles(r).indexOf(title) === -1) throw new Error("위험 포인트 '" + title + "' 없음: " + JSON.stringify(riskTitles(r)));
    }

    check("빈 입력·헤더가 아닌 입력 처리", function () {
      eq(Core.analyzeHeader("").ok, false);
      eq(Core.analyzeHeader("   \n ").ok, false);
      eq(Core.analyzeHeader("그냥 문장입니다").ok, false);
    });

    check("메일 날짜 파싱 (+0900 → UTC)", function () {
      var t = Core.parseMailDate("Mon, 04 Jan 2027 10:00:00 +0900");
      eq(t, Date.UTC(2027, 0, 4, 1, 0, 0), "+0900 변환");
      eq(Core.parseMailDate("Mon, 04 Jan 2027 10:00:00 +0000"), Date.UTC(2027, 0, 4, 10, 0, 0), "+0000");
      eq(Core.parseMailDate("4 Jan 2027 10:00 GMT"), Date.UTC(2027, 0, 4, 10, 0, 0), "GMT");
      eq(Core.parseMailDate("날짜 없음"), null, "잘못된 날짜");
    });

    check("주소 파싱: 표시 이름·주소·도메인", function () {
      var a = Core.parseMailbox("\"Example Shop\" <notice@example.com>");
      eq(a.name, "Example Shop");
      eq(a.address, "notice@example.com");
      eq(a.domain, "example.com");
      var b = Core.parseMailbox("help@example.org");
      eq(b.address, "help@example.org");
      eq(b.domain, "example.org");
      var c = Core.parseMailbox("\"security@example.org\" <notice@example.com>");
      ok(c.name.indexOf("@") !== -1, "표시 이름에 주소 포함");
    });

    check("기본 도메인(registrable) 계산", function () {
      eq(Core.baseDomain("mail.example.co.kr"), "example.co.kr");
      eq(Core.baseDomain("a.b.example.com"), "example.com");
      eq(Core.baseDomain("example.com"), "example.com");
    });

    check("헤더 펼침(unfold)과 본문 분리", function () {
      var p = Core.parseHeaders("Received: from a.example.com\n\tby b.example.com\nFrom: hong.gildong@example.com");
      eq(p.headers.length, 2);
      eq(p.headers[0].lower, "received");
      ok(p.headers[0].value.indexOf("by b.example.com") !== -1, "접힌 줄 합치기: " + p.headers[0].value);
      var r = Core.analyzeHeader("From: hong.gildong@example.com\nSubject: 안내\n\n본문 텍스트입니다.");
      ok(r.ok, "헤더+본문 ok");
      eq(r.bodyIgnored, true, "본문 제외 표시");
      eq(r.headers.length, 2);
    });

    check("Received 한 줄 파싱", function () {
      var h = Core.parseReceived("from mail.example.com (mail.example.com [192.0.2.25]) by mx.example.com with ESMTPS id def456; Mon, 04 Jan 2027 10:00:02 +0900");
      eq(h.fromHost, "mail.example.com");
      eq(h.fromIp, "192.0.2.25");
      eq(h.byHost, "mx.example.com");
      eq(h.proto, "ESMTPS");
      eq(h.time, Date.UTC(2027, 0, 4, 1, 0, 2));
    });

    check("샘플 1: 정상 메일 → SPF·DKIM·DMARC 통과 · 홉 2개 · 🟢 낮음", function () {
      var r = Core.analyzeHeader(SAMPLE_NORMAL);
      ok(r.ok, "ok");
      eq(r.spfState.key, "pass");
      eq(r.dkimState.key, "pass");
      eq(r.dmarcState.key, "pass");
      eq(r.auth.spf.mailfrom, "example.com");
      eq(r.auth.dkim.headerD, "example.com");
      eq(r.hops.length, 2, "홉 수");
      eq(r.hops[0].fromHost, "mail.example.com", "시간순 첫 홉");
      eq(r.hops[1].fromHost, "mx.example.com", "시간순 마지막 홉");
      eq(r.totalMs, 3000, "총 지연 3초");
      eq(r.hops[1].delayMs, 3000, "홉 간 지연");
      eq(r.risks.length, 0, "위험 포인트 없음: " + JSON.stringify(riskTitles(r)));
      eq(r.level.key, "low");
      ok(r.summary.indexOf("[모두닷 이메일 헤더 분석 요약]") === 0, "요약 헤더");
      ok(r.summary.indexOf("SPF: pass · DKIM: pass · DMARC: pass") !== -1, "요약 인증 결과");
    });

    check("샘플 2: SPF 소프트 실패·DMARC 실패·Reply-To 불일치 → 🔴 높음", function () {
      var r = Core.analyzeHeader(SAMPLE_BAD);
      ok(r.ok, "ok");
      eq(r.spfState.key, "softfail");
      eq(r.dkimState.key, "none");
      eq(r.dmarcState.key, "fail");
      eq(r.hops.length, 2);
      eq(r.totalMs, 450000, "총 지연 7분 30초");
      hasRisk(r, "SPF 소프트 실패");
      hasRisk(r, "DMARC 실패");
      hasRisk(r, "Reply-To 도메인 불일치");
      hasRisk(r, "Return-Path 도메인 불일치");
      eq(r.level.key, "high");
      eq(r.level.emoji, "🔴");
      ok(r.summary.indexOf("높음") !== -1, "요약에 높음");
    });

    check("홉 시간 역전·From 중복 탐지", function () {
      var raw = [
        "Received: from b.example.com (b.example.com [192.0.2.9]) by mx.example.net with ESMTP id 1; Mon, 04 Jan 2027 09:00:00 +0900",
        "Received: from a.example.com (a.example.com [192.0.2.8]) by b.example.com with ESMTP id 2; Mon, 04 Jan 2027 09:10:00 +0900",
        "From: one@example.com",
        "From: two@example.com",
        "Subject: test",
        "Date: Mon, 04 Jan 2027 09:10:00 +0900"
      ].join("\n");
      var r = Core.analyzeHeader(raw);
      hasRisk(r, "홉 시간 역전");
      hasRisk(r, "From 헤더 중복");
      ok(r.totalMs < 0, "총 지연 음수: " + r.totalMs);
      eq(r.level.key, "high");
    });

    check("표시 이름에 다른 이메일 주소 → 위험", function () {
      var raw = "From: \"security@example.org\" <notice@example.com>\nSubject: 안내\nDate: Mon, 04 Jan 2027 09:00:00 +0900";
      var r = Core.analyzeHeader(raw);
      hasRisk(r, "표시 이름에 다른 이메일 주소");
      ok(r.level.key === "caution" || r.level.key === "high", "주의 이상");
    });

    check("인증 결과가 없으면 판정 없음으로 표시(추측 금지)", function () {
      var r = Core.analyzeHeader("From: hong.gildong@example.com\nSubject: 안내\nDate: Mon, 04 Jan 2027 09:00:00 +0900");
      eq(r.spfState.key, "missing");
      eq(r.dkimState.key, "missing");
      eq(r.dmarcState.key, "missing");
      hasRisk(r, "SPF 판정 정보 없음");
      hasRisk(r, "Received 헤더 없음");
    });

    check("DMARC 실패 우선순위: 결과 여러 개면 실패를 우선 표시", function () {
      var r = Core.analyzeHeader("Authentication-Results: mx.example.net; spf=pass; dkim=pass; dkim=fail header.d=example.org\nFrom: a@example.com\nSubject: x");
      eq(r.dkimState.key, "fail", "dkim fail 우선");
      eq(r.spfState.key, "pass");
    });

    return results;
  }

  root.__runEmailHeaderTests = run;

  if (typeof module !== "undefined" && module.exports && typeof require === "function") {
    if (require.main === module) {
      var Core = require("../email-header.js");
      var res = run(Core);
      console.log("통과 " + res.passed + "건 / 전체 " + res.total + "건 (실패 " + res.failed + "건)");
      res.failures.forEach(function (f) { console.log("  ✗ " + f); });
      process.exit(res.failed ? 1 : 0);
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
