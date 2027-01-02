/* =========================================================
   파일·텍스트 해시 & 무결성 비교기 — hash-tool.js
   바닐라 JS · 100% 브라우저 로컬 처리 · 서버 전송 0
   - SHA-256 / SHA-512 / SHA-1: Web Crypto API(crypto.subtle.digest)
   - MD5: 순수 JS 구현(검증용 · 보안 용도 아님)
   - 기대 해시값을 붙여넣으면 길이로 알고리즘을 판별해 일치/불일치 판정
   ========================================================= */
(function (root) {
  "use strict";

  var MD5_K = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
  ];
  var MD5_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];

  var ALGOS = [
    { id: "md5", label: "MD5", hexLen: 32, note: "검증용 · 보안 용도 금지" },
    { id: "sha1", label: "SHA-1", hexLen: 40, note: "레거시 · 보안 용도 금지" },
    { id: "sha256", label: "SHA-256", hexLen: 64, note: "권장 · 무결성 검증 기본" },
    { id: "sha512", label: "SHA-512", hexLen: 128, note: "권장 · 더 긴 출력" }
  ];

  function utf8Bytes(str) {
    var s = String(str == null ? "" : str);
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        var c2 = s.charCodeAt(i + 1);
        if (c2 >= 0xdc00 && c2 <= 0xdfff) {
          var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
          out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
          i++;
        } else {
          out.push(0xef, 0xbf, 0xbd);
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        out.push(0xef, 0xbf, 0xbd);
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
    }
    return new Uint8Array(out);
  }

  function toHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      hex += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    }
    return hex;
  }

  function md5Bytes(input) {
    var bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    var len = bytes.length;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[len] = 0x80;
    var bitLen = len * 8;
    var lo = bitLen % 4294967296;
    var hi = Math.floor(bitLen / 4294967296);
    var p = paddedLen - 8;
    padded[p] = lo & 255;
    padded[p + 1] = (lo >>> 8) & 255;
    padded[p + 2] = (lo >>> 16) & 255;
    padded[p + 3] = (lo >>> 24) & 255;
    padded[p + 4] = hi & 255;
    padded[p + 5] = (hi >>> 8) & 255;
    padded[p + 6] = (hi >>> 16) & 255;
    padded[p + 7] = (hi >>> 24) & 255;

    var a0 = 0x67452301;
    var b0 = 0xefcdab89;
    var c0 = 0x98badcfe;
    var d0 = 0x10325476;
    var M = new Array(16);
    for (var off = 0; off < paddedLen; off += 64) {
      for (var i = 0; i < 16; i++) {
        var j = off + i * 4;
        M[i] = (padded[j] | (padded[j + 1] << 8) | (padded[j + 2] << 16) | (padded[j + 3] << 24)) | 0;
      }
      var A = a0;
      var B = b0;
      var C = c0;
      var D = d0;
      for (var r = 0; r < 64; r++) {
        var F;
        var g;
        if (r < 16) {
          F = (B & C) | (~B & D);
          g = r;
        } else if (r < 32) {
          F = (D & B) | (~D & C);
          g = (5 * r + 1) % 16;
        } else if (r < 48) {
          F = B ^ C ^ D;
          g = (3 * r + 5) % 16;
        } else {
          F = C ^ (B | ~D);
          g = (7 * r) % 16;
        }
        F = (F + A + MD5_K[r] + M[g]) | 0;
        A = D;
        D = C;
        C = B;
        var s = MD5_S[r];
        B = (B + (((F << s) | (F >>> (32 - s))) | 0)) | 0;
      }
      a0 = (a0 + A) | 0;
      b0 = (b0 + B) | 0;
      c0 = (c0 + C) | 0;
      d0 = (d0 + D) | 0;
    }
    var out = new Uint8Array(16);
    var words = [a0, b0, c0, d0];
    for (var w = 0; w < 4; w++) {
      var v = words[w] >>> 0;
      out[w * 4] = v & 255;
      out[w * 4 + 1] = (v >>> 8) & 255;
      out[w * 4 + 2] = (v >>> 16) & 255;
      out[w * 4 + 3] = (v >>> 24) & 255;
    }
    return out;
  }

  function md5Hex(input) {
    if (typeof input === "string") return toHex(md5Bytes(utf8Bytes(input)));
    return toHex(md5Bytes(input));
  }

  function normalizeHash(value) {
    var s = String(value == null ? "" : value).trim().toLowerCase();
    s = s.replace(/^(md5|sha-?1|sha-?256|sha-?512)\s*[:=]\s*/, "");
    s = s.replace(/[\s:-]/g, "");
    return s;
  }

  function classifyExpected(value) {
    var n = normalizeHash(value);
    if (!n) return { ok: false, reason: "empty", length: 0, algo: null, error: "" };
    if (!/^[0-9a-f]+$/.test(n)) {
      return { ok: false, reason: "chars", length: n.length, algo: null, error: "16진수(0-9, a-f) 문자가 아닌 값이 있습니다." };
    }
    for (var i = 0; i < ALGOS.length; i++) {
      if (ALGOS[i].hexLen === n.length) return { ok: true, reason: "", length: n.length, algo: ALGOS[i], error: "" };
    }
    return { ok: false, reason: "length", length: n.length, algo: null, error: "해시 길이 " + n.length + "자는 MD5(32)·SHA-1(40)·SHA-256(64)·SHA-512(128) 중 어디에도 맞지 않습니다." };
  }

  function compareHash(expected, results) {
    var c = classifyExpected(expected);
    if (c.reason === "empty") return { ok: false, state: "empty", algo: null, match: null, detail: "" };
    if (!c.ok) return { ok: false, state: "invalid", algo: null, match: null, detail: c.error };
    var want = normalizeHash(expected);
    var got = results && results[c.algo.id] ? String(results[c.algo.id]).toLowerCase() : "";
    if (!got) {
      return { ok: false, state: "noresult", algo: c.algo, match: null, detail: "먼저 해시할 텍스트나 파일을 입력하세요." };
    }
    var match = want === got;
    return {
      ok: true,
      state: match ? "match" : "mismatch",
      algo: c.algo,
      match: match,
      expected: want,
      actual: got,
      detail: match
        ? c.algo.label + " 해시가 기대값과 일치합니다."
        : c.algo.label + " 해시가 기대값과 다릅니다. 파일이 변조되었거나 다른 파일·텍스트일 수 있습니다."
    };
  }

  function formatBytes(n) {
    var v = Number(n) || 0;
    if (v < 1024) return v + " B";
    if (v < 1024 * 1024) return (Math.round(v / 102.4) / 10) + " KB";
    if (v < 1024 * 1024 * 1024) return (Math.round(v / (1024 * 1024) * 10) / 10) + " MB";
    return (Math.round(v / (1024 * 1024 * 1024) * 10) / 10) + " GB";
  }

  root.HashCore = {
    ALGOS: ALGOS,
    utf8Bytes: utf8Bytes,
    toHex: toHex,
    md5Bytes: md5Bytes,
    md5Hex: md5Hex,
    normalizeHash: normalizeHash,
    classifyExpected: classifyExpected,
    compareHash: compareHash,
    formatBytes: formatBytes
  };
  if (typeof module !== "undefined" && module.exports) module.exports = root.HashCore;

  /* =========================================================
     UI (브라우저에서만 실행)
     ========================================================= */
  if (typeof document === "undefined") return;

  var MAX_FILE = 100 * 1024 * 1024;
  var SAMPLE_MATCH_HASH = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"; // SHA-256("hello")
  var SAMPLE_MISMATCH_HASH = "ce06092fb948d9ffac7d1a376e404b26b7575bcc11ee05a4615fef4fec3a308b"; // SHA-256("hello!")

  function byId(id) { return document.getElementById(id); }
  function setText(id, text) { var el = byId(id); if (el) el.textContent = text; }

  var state = { mode: "text", hashes: null, label: "", seq: 0 };

  function setResultEmpty() {
    state.hashes = null;
    state.label = "";
    var out = byId("hash-result");
    if (out) out.hidden = true;
    var empty = byId("hash-empty");
    if (empty) empty.hidden = false;
    setText("hash-status", "");
    updateVerdict();
  }

  function showStatus(msg) { setText("hash-status", msg); }

  function applyResults(hashes, label) {
    state.hashes = hashes;
    state.label = label;
    var out = byId("hash-result");
    var empty = byId("hash-empty");
    if (out) out.hidden = false;
    if (empty) empty.hidden = true;
    for (var i = 0; i < ALGOS.length; i++) {
      var id = ALGOS[i].id;
      setText("hash-out-" + id, hashes[id] || "(계산 불가)");
    }
    updateVerdict();
  }

  function updateVerdict() {
    var expectedEl = byId("hash-expected");
    var box = byId("hash-verdict");
    if (!expectedEl || !box) return;
    var r = compareHash(expectedEl.value, state.hashes || {});
    box.setAttribute("data-state", r.state);
    setText("hash-verdict-title",
      r.state === "match" ? "✅ 일치" :
        r.state === "mismatch" ? "❌ 불일치" :
          r.state === "invalid" ? "⚠️ 형식 확인" :
            r.state === "noresult" ? "— 비교 대기" : "— 기대 해시값 없음");
    setText("hash-verdict-detail",
      r.state === "empty" ? "기대 해시값을 붙여넣으면 길이로 알고리즘을 판별해 일치 여부를 판정합니다." :
        r.state === "noresult" ? "해시 결과가 나오면 자동으로 비교합니다." :
          r.detail);
    var algoEl = byId("hash-verdict-algo");
    if (algoEl) {
      algoEl.textContent = r.algo ? "판별한 알고리즘: " + r.algo.label + " (" + r.algo.hexLen + "자)" : "";
    }
    var expEl = byId("hash-verdict-expected");
    var actEl = byId("hash-verdict-actual");
    if (expEl) expEl.textContent = r.expected || "";
    if (actEl) actEl.textContent = r.actual || "";
    var detailWrap = byId("hash-verdict-compare");
    if (detailWrap) detailWrap.hidden = !(r.state === "match" || r.state === "mismatch");

    var rows = document.querySelectorAll("#hash-result .hash-row");
    for (var i = 0; i < rows.length; i++) {
      var rid = rows[i].getAttribute("data-algo");
      rows[i].classList.toggle("is-match", !!(r.algo && r.algo.id === rid && r.state === "match"));
      rows[i].classList.toggle("is-mismatch", !!(r.algo && r.algo.id === rid && r.state === "mismatch"));
    }
  }

  function hasSubtle() {
    return typeof crypto !== "undefined" && crypto && crypto.subtle && typeof crypto.subtle.digest === "function";
  }

  function digestHex(algorithm, bytes) {
    return crypto.subtle.digest(algorithm, bytes).then(function (buf) {
      return toHex(new Uint8Array(buf));
    });
  }

  function computeFromBytes(bytes, label) {
    var seq = ++state.seq;
    var md5 = md5Hex(bytes);
    if (!hasSubtle()) {
      if (seq !== state.seq) return;
      setText("hash-crypto-note", "이 환경(HTTPS 아님)에서는 Web Crypto를 쓸 수 없어 MD5만 계산했습니다. SHA 계열은 HTTPS 주소에서 사용하세요.");
      var note = byId("hash-crypto-note");
      if (note) note.hidden = false;
      showStatus("MD5만 계산 완료");
      applyResults({ md5: md5, sha1: "", sha256: "", sha512: "" }, label);
      return;
    }
    var note = byId("hash-crypto-note");
    if (note) note.hidden = true;
    showStatus("계산 중…");
    Promise.all([
      digestHex("SHA-1", bytes),
      digestHex("SHA-256", bytes),
      digestHex("SHA-512", bytes)
    ]).then(function (vals) {
      if (seq !== state.seq) return;
      showStatus("계산 완료 · " + label);
      applyResults({ md5: md5, sha1: vals[0], sha256: vals[1], sha512: vals[2] }, label);
    }).catch(function () {
      if (seq !== state.seq) return;
      showStatus("SHA 계산에 실패했습니다. MD5만 표시합니다.");
      applyResults({ md5: md5, sha1: "", sha256: "", sha512: "" }, label);
    });
  }

  var textDebounce = null;

  function renderText() {
    var el = byId("hash-text");
    if (!el) return;
    var text = el.value;
    if (text === "") {
      state.seq++;
      setResultEmpty();
      return;
    }
    var bytes = utf8Bytes(text);
    computeFromBytes(bytes, "텍스트 · " + formatBytes(bytes.length) + " (" + bytes.length.toLocaleString() + "바이트)");
  }

  function handleFile(file) {
    if (!file) return;
    var info = byId("hash-file-info");
    if (file.size > MAX_FILE) {
      if (info) info.textContent = "파일이 100MB를 넘습니다(현재 " + formatBytes(file.size) + "). 더 작은 파일을 선택해 주세요.";
      state.seq++;
      setResultEmpty();
      return;
    }
    if (info) {
      info.textContent = file.name + " · " + formatBytes(file.size) + (file.type ? " · " + file.type : "") +
        " · 수정 " + (file.lastModified ? new Date(file.lastModified).toLocaleString("ko-KR") : "알 수 없음");
    }
    showStatus("파일을 읽는 중…");
    file.arrayBuffer().then(function (buf) {
      var bytes = new Uint8Array(buf);
      computeFromBytes(bytes, "파일 · " + file.name + " (" + formatBytes(file.size) + ")");
    }).catch(function () {
      showStatus("파일을 읽지 못했습니다.");
    });
  }

  function switchMode(mode) {
    state.mode = mode;
    var tabs = document.querySelectorAll(".hash-tab");
    for (var i = 0; i < tabs.length; i++) {
      var on = tabs[i].getAttribute("data-mode") === mode;
      tabs[i].setAttribute("aria-selected", on ? "true" : "false");
      tabs[i].tabIndex = on ? 0 : -1;
    }
    var tp = byId("hash-panel-text");
    var fp = byId("hash-panel-file");
    if (tp) tp.hidden = mode !== "text";
    if (fp) fp.hidden = mode !== "file";
  }

  function initHash() {
    var textEl = byId("hash-text");
    if (!textEl) return;

    textEl.addEventListener("input", function () {
      if (textDebounce) clearTimeout(textDebounce);
      textDebounce = setTimeout(renderText, 140);
    });

    var tabs = document.querySelectorAll(".hash-tab");
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].addEventListener("click", function () { switchMode(this.getAttribute("data-mode")); });
    }

    var fileEl = byId("hash-file");
    if (fileEl) {
      fileEl.addEventListener("change", function () {
        handleFile(fileEl.files && fileEl.files[0]);
      });
    }
    var drop = byId("hash-drop");
    if (drop) {
      ["dragenter", "dragover"].forEach(function (evt) {
        drop.addEventListener(evt, function (e) { e.preventDefault(); drop.classList.add("is-drag"); });
      });
      ["dragleave", "drop"].forEach(function (evt) {
        drop.addEventListener(evt, function (e) { e.preventDefault(); drop.classList.remove("is-drag"); });
      });
      drop.addEventListener("drop", function (e) {
        var files = e.dataTransfer && e.dataTransfer.files;
        if (files && files.length) {
          switchMode("file");
          handleFile(files[0]);
        }
      });
    }

    var expectedEl = byId("hash-expected");
    if (expectedEl) expectedEl.addEventListener("input", updateVerdict);

    var sMatch = byId("hash-sample-match");
    if (sMatch) {
      sMatch.addEventListener("click", function () {
        switchMode("text");
        textEl.value = "hello";
        if (expectedEl) expectedEl.value = SAMPLE_MATCH_HASH;
        renderText();
      });
    }
    var sMismatch = byId("hash-sample-mismatch");
    if (sMismatch) {
      sMismatch.addEventListener("click", function () {
        switchMode("text");
        textEl.value = "hello";
        if (expectedEl) expectedEl.value = SAMPLE_MISMATCH_HASH;
        renderText();
      });
    }
    var clearBtn = byId("hash-clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        textEl.value = "";
        if (expectedEl) expectedEl.value = "";
        if (fileEl) fileEl.value = "";
        setText("hash-file-info", "");
        state.seq++;
        setResultEmpty();
        try { textEl.focus(); } catch (e) {}
      });
    }
    setResultEmpty();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initHash);
  } else {
    initHash();
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
