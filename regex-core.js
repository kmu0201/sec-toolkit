/* =========================================================
   정규식(Regex) 테스터 + 치환기 — regex-core.js
   순수 코어(DOM 없이 동작) · QuickJS 단위 테스트 대상
   - 패턴·플래그(g/i/m/s)·테스트 문자열 → 일치 목록·캡처 그룹·치환 결과
   - ReDoS 방지: 패턴 300자·문자열 20,000자·일치 최대 1,000건 제한,
     중첩 수량자 경고(detectRedos). 실제 실행은 regex-worker.js에서
     시간 제한(0.4초)과 함께 돌린다.
   ========================================================= */
(function (root) {
  "use strict";

  var MAX_PATTERN = 300;
  var MAX_TEXT = 20000;
  var MAX_MATCHES = 1000;
  var ALLOWED_FLAGS = ["g", "i", "m", "s"];

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeFlags(flags) {
    var f = String(flags == null ? "" : flags);
    var out = "";
    for (var i = 0; i < ALLOWED_FLAGS.length; i++) {
      if (f.indexOf(ALLOWED_FLAGS[i]) !== -1) out += ALLOWED_FLAGS[i];
    }
    return out;
  }

  function validatePattern(pattern) {
    if (typeof pattern !== "string" || pattern === "") {
      return { ok: false, error: "정규식 패턴을 입력하세요." };
    }
    if (pattern.length > MAX_PATTERN) {
      return { ok: false, error: "패턴은 " + MAX_PATTERN + "자까지 입력할 수 있습니다. (현재 " + pattern.length + "자)" };
    }
    return { ok: true, error: "" };
  }

  /* 중첩 수량자(예: (a+)+, (.*)* , (\\w+)*) 탐지 — 차단하지 않고 경고만 띄운다. */
  function detectRedos(pattern) {
    var p = String(pattern == null ? "" : pattern);
    if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})/.test(p)) return true;
    if (/\((?:[^()\\]|\\.)*\|\s*(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})/.test(p)) return true;
    return false;
  }

  function buildRegExp(pattern, flags) {
    var v = validatePattern(pattern);
    if (!v.ok) return { ok: false, error: v.error };
    var f = normalizeFlags(flags);
    try {
      return { ok: true, re: new RegExp(pattern, f), flags: f };
    } catch (e) {
      return { ok: false, error: "정규식 문법 오류: " + (e && e.message ? e.message : String(e)) };
    }
  }

  function matchInfo(m) {
    var groups = [];
    for (var i = 1; i < m.length; i++) {
      groups.push({ index: i, value: m[i] === undefined ? null : m[i] });
    }
    var named = [];
    try {
      if (m.groups) {
        var keys = Object.keys(m.groups);
        for (var k = 0; k < keys.length; k++) {
          named.push({ name: keys[k], value: m.groups[keys[k]] === undefined ? null : m.groups[keys[k]] });
        }
      }
    } catch (e) { /* named group 미지원 브라우저 무시 */ }
    return { index: m.index, match: m[0], groups: groups, named: named };
  }

  function runRegex(pattern, flags, text) {
    var t = typeof text === "string" ? text : String(text == null ? "" : text);
    if (t.length > MAX_TEXT) {
      return { ok: false, error: "테스트 문자열은 20,000자까지 지원합니다. (현재 " + t.length + "자)" };
    }
    var b = buildRegExp(pattern, flags);
    if (!b.ok) return { ok: false, error: b.error };
    var re = b.re;
    var global = b.flags.indexOf("g") !== -1;
    var matches = [];
    var truncated = false;
    var guard = 0;
    var m;
    if (global) {
      while ((m = re.exec(t)) !== null) {
        matches.push(matchInfo(m));
        if (m[0].length === 0) {
          if (re.lastIndex >= t.length) break;
          re.lastIndex = re.lastIndex + 1;
        }
        if (matches.length >= MAX_MATCHES) { truncated = true; break; }
        if (++guard > MAX_MATCHES + 10) break;
      }
    } else {
      m = re.exec(t);
      if (m) matches.push(matchInfo(m));
    }
    return {
      ok: true,
      error: "",
      matches: matches,
      truncated: truncated,
      flags: b.flags,
      redos: detectRedos(pattern)
    };
  }

  function replaceText(pattern, flags, text, replacement) {
    var t = typeof text === "string" ? text : String(text == null ? "" : text);
    if (t.length > MAX_TEXT) {
      return { ok: false, error: "테스트 문자열은 20,000자까지 지원합니다. (현재 " + t.length + "자)" };
    }
    var b = buildRegExp(pattern, flags);
    if (!b.ok) return { ok: false, error: b.error };
    try {
      var out = t.replace(b.re, String(replacement == null ? "" : replacement));
      return { ok: true, error: "", result: out };
    } catch (e) {
      return { ok: false, error: "치환 중 오류: " + (e && e.message ? e.message : String(e)) };
    }
  }

  /* 일치 구간을 <mark>로 감싼 미리보기 HTML (모든 텍스트는 이스케이프) */
  function highlightMatches(text, matches) {
    var s = String(text == null ? "" : text);
    var list = matches || [];
    var out = "";
    var pos = 0;
    for (var i = 0; i < list.length; i++) {
      var m = list[i];
      if (m.match.length === 0) continue;
      if (m.index < pos) continue;
      out += escapeHtml(s.slice(pos, m.index));
      out += '<mark class="rx-match">' + escapeHtml(s.slice(m.index, m.index + m.match.length)) + "</mark>";
      pos = m.index + m.match.length;
    }
    out += escapeHtml(s.slice(pos));
    return out;
  }

  /* 실무 프리셋 — 모두 더미/문서용 예시(example.com·192.0.2.0/24 등)만 사용한다. */
  var PRESETS = [
    {
      id: "ipv4",
      label: "IPv4",
      pattern: "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b",
      sample: "접속 기록: 192.0.2.10, 198.51.100.7, 203.0.113.254 (잘못된 값 999.1.1.1은 제외)",
      replacement: "[IP]"
    },
    {
      id: "email",
      label: "이메일",
      pattern: "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
      sample: "보낸 사람: hong.gildong@example.com, 문의: help@example.org",
      replacement: "[이메일]"
    },
    {
      id: "url",
      label: "URL",
      pattern: "https?:\\/\\/[^\\s<>\"']+",
      sample: "공지 " + "https:" + "//example.com/notice?id=12&page=2" + " 를 확인하세요.",
      replacement: "[URL]"
    },
    {
      id: "date",
      label: "날짜(YYYY-MM-DD)",
      pattern: "\\b(\\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\\d|3[01])\\b",
      sample: "기간: 2027-01-03 ~ 2027-02-28 (잘못된 값 2027-13-40은 제외)",
      replacement: "$1. $2. $3."
    },
    {
      id: "phone",
      label: "전화(휴대폰 형식)",
      pattern: "\\b(01[016789])-?(\\d{3,4})-?(\\d{4})\\b",
      sample: "대표번호 010-1234-5678, 보조 010-9876-5432",
      replacement: "$1-$2-$3"
    }
  ];

  function presetById(id) {
    for (var i = 0; i < PRESETS.length; i++) {
      if (PRESETS[i].id === id) return PRESETS[i];
    }
    return null;
  }

  root.RegexToolCore = {
    MAX_PATTERN: MAX_PATTERN,
    MAX_TEXT: MAX_TEXT,
    MAX_MATCHES: MAX_MATCHES,
    ALLOWED_FLAGS: ALLOWED_FLAGS,
    PRESETS: PRESETS,
    presetById: presetById,
    escapeHtml: escapeHtml,
    normalizeFlags: normalizeFlags,
    validatePattern: validatePattern,
    detectRedos: detectRedos,
    runRegex: runRegex,
    replaceText: replaceText,
    highlightMatches: highlightMatches
  };
  if (typeof module !== "undefined" && module.exports) module.exports = root.RegexToolCore;
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
