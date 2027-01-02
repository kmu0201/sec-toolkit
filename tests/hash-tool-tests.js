/* =========================================================
   파일·텍스트 해시 & 무결성 비교기 — 코어 단위 테스트
   실행: python3 tests/run-tests.py  (QuickJS)
   ========================================================= */
(function (root) {
  "use strict";

  var SHA256_HELLO = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
  var SHA256_HELLO_BANG = "ce06092fb948d9ffac7d1a376e404b26b7575bcc11ee05a4615fef4fec3a308b";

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

    check("MD5 표준 시험 벡터(빈 문자열·abc·test)", function () {
      eq(Core.md5Hex(""), "d41d8cd98f00b204e9800998ecf8427e");
      eq(Core.md5Hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
      eq(Core.md5Hex("test"), "098f6bcd4621d373cade4e832627b4f6");
      eq(Core.md5Hex("hello"), "5d41402abc4b2a76b9719d911017c592");
    });

    check("MD5 UTF-8 한글·이모지", function () {
      eq(Core.md5Hex("안녕하세요"), "209bebae3eb7363d9b080a66f9e306ef");
      eq(Core.md5Hex("😀"), "2a02eac39d716a70ecf37579185927b6");
      eq(Core.utf8Bytes("가").length, 3);
      eq(Core.utf8Bytes("😀").length, 4);
    });

    check("MD5 블록 경계(55·56·57·63·64·65·100·1000자)", function () {
      // new Array(n+1).join("a") = n자의 'a'
      eq(Core.md5Hex(new Array(56).join("a")), "ef1772b6dff9a122358552954ad0df65");
      eq(Core.md5Hex(new Array(57).join("a")), "3b0c8ac703f828b04c6c197006d17218");
      eq(Core.md5Hex(new Array(58).join("a")), "652b906d60af96844ebd21b674f35e93");
      eq(Core.md5Hex(new Array(64).join("a")), "b06521f39153d618550606be297466d5");
      eq(Core.md5Hex(new Array(65).join("a")), "014842d480b571495a4a0363793f7367");
      eq(Core.md5Hex(new Array(66).join("a")), "c743a45e0d2e6a95cb859adae0248435");
      eq(Core.md5Hex(new Array(101).join("a")), "36a92cc94a9e0fa21f625f8bfb007adf");
      eq(Core.md5Hex(new Array(1001).join("a")), "cabe45dcc9ae5b66ba86600cca6b8ba8");
    });

    check("기대 해시값 정규화(대문자·공백·라벨 제거)", function () {
      var upper = "SHA-256: " + SHA256_HELLO.toUpperCase();
      eq(Core.normalizeHash(upper), SHA256_HELLO);
      eq(Core.normalizeHash("  md5 = 5D41402ABC4B2A76B9719D911017C592 "), "5d41402abc4b2a76b9719d911017c592");
      eq(Core.normalizeHash("9f86 d081 884c 7d65"), "9f86d081884c7d65");
    });

    check("해시 길이로 알고리즘 판별", function () {
      eq(Core.classifyExpected("a".repeat(32)).algo.id, "md5");
      eq(Core.classifyExpected("a".repeat(40)).algo.id, "sha1");
      eq(Core.classifyExpected("a".repeat(64)).algo.id, "sha256");
      eq(Core.classifyExpected("a".repeat(128)).algo.id, "sha512");
      eq(Core.classifyExpected("a".repeat(63)).reason, "length");
      eq(Core.classifyExpected("z".repeat(64)).reason, "chars");
      eq(Core.classifyExpected("").reason, "empty");
    });

    check("일치 판정: 같은 해시(대소문자·라벨 무시) → match", function () {
      var r = Core.compareHash("SHA256: " + SHA256_HELLO.toUpperCase(), { sha256: SHA256_HELLO });
      eq(r.state, "match");
      eq(r.match, true);
      eq(r.algo.id, "sha256");
    });

    check("불일치 판정: 다른 해시 → mismatch", function () {
      var r = Core.compareHash(SHA256_HELLO_BANG, { sha256: SHA256_HELLO });
      eq(r.state, "mismatch");
      eq(r.match, false);
      ok(r.detail.indexOf("다릅니다") !== -1, "불일치 안내");
    });

    check("결과 없음·형식 오류 상태", function () {
      eq(Core.compareHash(SHA256_HELLO, null).state, "noresult");
      eq(Core.compareHash("xyz", { sha256: SHA256_HELLO }).state, "invalid");
      eq(Core.compareHash("", { sha256: SHA256_HELLO }).state, "empty");
    });

    check("바이트 표기", function () {
      eq(Core.formatBytes(0), "0 B");
      eq(Core.formatBytes(1024), "1 KB");
      eq(Core.formatBytes(1024 * 1024), "1 MB");
    });

    return results;
  }

  root.__runHashToolTests = run;

  if (typeof module !== "undefined" && module.exports && typeof require === "function") {
    if (require.main === module) {
      var Core = require("../hash-tool.js");
      var res = run(Core);
      console.log("통과 " + res.passed + "건 / 전체 " + res.total + "건 (실패 " + res.failed + "건)");
      res.failures.forEach(function (f) { console.log("  ✗ " + f); });
      process.exit(res.failed ? 1 : 0);
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
