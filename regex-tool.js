/* =========================================================
   정규식(Regex) 테스터 + 치환기 — regex-tool.js (UI)
   - 입력: 패턴·플래그(g/i/m/s)·테스트 문자열·치환 문자열
   - 출력: 실시간 하이라이트, 캡처 그룹 표, 치환 미리보기
   - 실행: regex-worker.js(별도 스레드) + 0.4초 제한 시간(ReDoS 가드)
   - 외부 요청·서버 전송 0
   ========================================================= */
(function () {
  "use strict";
  if (typeof document === "undefined" || typeof window === "undefined") return;
  var Core = window.RegexToolCore;
  if (!Core) return;

  var TIMEOUT_MS = 400;
  var worker = null;
  var busy = false;
  var reqSeq = 0;
  var timer = null;
  var debounceTimer = null;
  var lastPayload = null;

  function byId(id) { return document.getElementById(id); }
  function setText(id, text) { var el = byId(id); if (el) el.textContent = text; }
  function esc(s) { return Core.escapeHtml(s); }

  function currentFlags() {
    var boxes = document.querySelectorAll("input.regex-flag");
    var out = "";
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked) out += boxes[i].value;
    }
    return Core.normalizeFlags(out);
  }

  function showEmpty() {
    var resultEl = byId("regex-result");
    if (resultEl) resultEl.hidden = true;
    var emptyEl = byId("regex-empty");
    if (emptyEl) emptyEl.hidden = false;
    setText("regex-error", "");
    setText("regex-status", "");
    setText("regex-redos", "");
  }

  function showError(msg) {
    var resultEl = byId("regex-result");
    if (resultEl) resultEl.hidden = true;
    var emptyEl = byId("regex-empty");
    if (emptyEl) emptyEl.hidden = true;
    setText("regex-error", msg);
    setText("regex-status", "");
    setText("regex-redos", "");
  }

  function renderMatches(text, res) {
    var resultEl = byId("regex-result");
    var emptyEl = byId("regex-empty");
    if (resultEl) resultEl.hidden = false;
    if (emptyEl) emptyEl.hidden = true;
    setText("regex-error", "");

    var status = res.matches.length + "개 일치";
    if (res.flags.indexOf("g") === -1) status += " · g 플래그가 없어 첫 일치만 검사";
    if (res.truncated) status += " · 앞 " + Core.MAX_MATCHES + "개만 표시";
    setText("regex-status", status);

    var redosEl = byId("regex-redos");
    if (redosEl) {
      if (res.redos) {
        redosEl.textContent = "주의: 중첩 수량자(예: (a+)+)가 있어 입력에 따라 실행이 매우 느려질 수 있습니다. 0.4초를 넘기면 자동으로 중단합니다.";
        redosEl.hidden = false;
      } else {
        redosEl.textContent = "";
        redosEl.hidden = true;
      }
    }

    var hlEl = byId("regex-highlight");
    if (hlEl) hlEl.innerHTML = Core.highlightMatches(text, res.matches);

    // 캡처 그룹 표 (앞 20개 일치만)
    var tbody = byId("regex-groups");
    if (tbody) {
      var rows = [];
      var limit = Math.min(res.matches.length, 20);
      for (var mi = 0; mi < limit; mi++) {
        var m = res.matches[mi];
        rows.push('<tr><td class="rx-num">' + (mi + 1) + '</td><td class="rx-grp">0 (전체)</td><td>' +
          (m.match === "" ? '<span class="rx-empty-val">(빈 문자열)</span>' : esc(m.match)) + "</td></tr>");
        for (var gi = 0; gi < m.groups.length; gi++) {
          var g = m.groups[gi];
          rows.push('<tr><td class="rx-num">' + (mi + 1) + '</td><td class="rx-grp">' + g.index + "</td><td>" +
            (g.value === null ? '<span class="rx-empty-val">(참여하지 않음)</span>' : (g.value === "" ? '<span class="rx-empty-val">(빈 문자열)</span>' : esc(g.value))) + "</td></tr>");
        }
        for (var ni = 0; ni < m.named.length; ni++) {
          var ng = m.named[ni];
          rows.push('<tr><td class="rx-num">' + (mi + 1) + '</td><td class="rx-grp">이름: ' + esc(ng.name) + "</td><td>" +
            (ng.value == null ? '<span class="rx-empty-val">(참여하지 않음)</span>' : (ng.value === "" ? '<span class="rx-empty-val">(빈 문자열)</span>' : esc(ng.value))) + "</td></tr>");
        }
      }
      if (!rows.length) {
        rows.push('<tr><td colspan="3" class="rx-empty-val">일치 항목이 없습니다.</td></tr>');
      }
      tbody.innerHTML = rows.join("");
    }
    var gnote = byId("regex-groups-note");
    if (gnote) {
      gnote.textContent = res.matches.length > 20 ? "표에는 앞 20개 일치만 표시합니다. (전체 " + res.matches.length + "개)" : "";
    }
  }

  function renderReplace(res, rep, replacement) {
    var noteEl = byId("regex-replace-note");
    var outEl = byId("regex-replace-out");
    if (!outEl) return;
    if (replacement === "") {
      outEl.textContent = "";
      if (noteEl) noteEl.textContent = "치환 문자열을 입력하면 치환 결과가 여기에 표시됩니다. (예: $1, $&, $$)";
      return;
    }
    if (!rep || !rep.ok) {
      outEl.textContent = "";
      if (noteEl) noteEl.textContent = rep && rep.error ? rep.error : "";
      return;
    }
    outEl.textContent = rep.result;
    if (noteEl) {
      noteEl.textContent = "치환 미리보기 · " + res.matches.length + "개 일치" +
        (res.flags.indexOf("g") === -1 ? " (g 플래그가 없어 첫 일치만 치환)" : "") +
        " · $1은 첫 번째 캡처 그룹, $&는 일치한 전체 문자열";
    }
  }

  function applyResult(text, replacement, data) {
    var res = data.result;
    if (!res || !res.ok) {
      showError(res && res.error ? res.error : "정규식을 실행하지 못했습니다.");
      return;
    }
    renderMatches(text, res);
    renderReplace(res, data.replace, replacement);
  }

  function applySync(payload) {
    var res = Core.runRegex(payload.pattern, payload.flags, payload.text);
    var rep = res.ok ? Core.replaceText(payload.pattern, payload.flags, payload.text, payload.replacement) : null;
    applyResult(payload.text, payload.replacement, { result: res, replace: rep });
  }

  function onWorkerMessage(event) {
    var data = event.data || {};
    if (data.id !== reqSeq) return;
    if (timer) { clearTimeout(timer); timer = null; }
    busy = false;
    if (!lastPayload) return;
    applyResult(lastPayload.text, lastPayload.replacement, data);
  }

  function onWorkerError() {
    if (timer) { clearTimeout(timer); timer = null; }
    busy = false;
    try { if (worker) worker.terminate(); } catch (e) {}
    worker = null;
    // 워커 파일을 불러오지 못한 경우: 길이 제한을 둔 동기 실행으로 대체
    if (lastPayload) applySync(lastPayload);
  }

  function dropWorker() {
    if (timer) { clearTimeout(timer); timer = null; }
    if (worker) { try { worker.terminate(); } catch (e) {} }
    worker = null;
    busy = false;
  }

  function runInWorker(payload) {
    if (typeof Worker === "undefined") { applySync(payload); return; }
    if (busy) dropWorker(); // 이전 요청은 버리고 최신 입력만 실행
    if (!worker) {
      try {
        worker = new Worker("regex-worker.js");
        worker.onmessage = onWorkerMessage;
        worker.onerror = onWorkerError;
      } catch (e) {
        worker = null;
        applySync(payload);
        return;
      }
    }
    busy = true;
    var myId = ++reqSeq;
    timer = setTimeout(function () {
      if (myId !== reqSeq) return;
      dropWorker();
      showError("정규식 실행이 " + (TIMEOUT_MS / 1000) + "초를 넘어 중단했습니다. 중첩 수량자(예: (a+)+) 등 과도한 백트래킹이 없는지 확인하고 패턴을 단순화해 주세요.");
    }, TIMEOUT_MS);
    try {
      worker.postMessage({ id: myId, pattern: payload.pattern, flags: payload.flags, text: payload.text, replacement: payload.replacement });
    } catch (e) {
      dropWorker();
      applySync(payload);
    }
  }

  function render() {
    var patternEl = byId("regex-pattern");
    var textEl = byId("regex-text");
    var repEl = byId("regex-replacement");
    if (!patternEl || !textEl) return;
    var pattern = patternEl.value;
    var text = textEl.value;
    var replacement = repEl ? repEl.value : "";
    var flags = currentFlags();

    if (pattern === "" && text === "") {
      dropWorker();
      showEmpty();
      return;
    }
    if (pattern === "") {
      dropWorker();
      showEmpty();
      return;
    }
    var v = Core.validatePattern(pattern);
    if (!v.ok) { dropWorker(); showError(v.error); return; }
    try {
      new RegExp(pattern, flags); // 문법만 즉시 검사(실행 안 함)
    } catch (e) {
      dropWorker();
      showError("정규식 문법 오류: " + (e && e.message ? e.message : String(e)));
      return;
    }
    if (text.length > Core.MAX_TEXT) {
      dropWorker();
      showError("테스트 문자열은 20,000자까지 지원합니다. (현재 " + text.length + "자)");
      return;
    }
    lastPayload = { pattern: pattern, flags: flags, text: text, replacement: replacement };
    runInWorker(lastPayload);
  }

  function schedule() {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(render, 130);
  }

  function initRegex() {
    var patternEl = byId("regex-pattern");
    if (!patternEl) return;
    patternEl.addEventListener("input", schedule);
    var textEl = byId("regex-text");
    if (textEl) textEl.addEventListener("input", schedule);
    var repEl = byId("regex-replacement");
    if (repEl) repEl.addEventListener("input", schedule);
    var boxes = document.querySelectorAll("input.regex-flag");
    for (var i = 0; i < boxes.length; i++) boxes[i].addEventListener("change", schedule);

    var presetBtns = document.querySelectorAll(".regex-preset");
    for (var p = 0; p < presetBtns.length; p++) {
      presetBtns[p].addEventListener("click", function () {
        var preset = Core.presetById(this.getAttribute("data-preset"));
        if (!preset) return;
        patternEl.value = preset.pattern;
        if (textEl) textEl.value = preset.sample;
        if (repEl) repEl.value = preset.replacement;
        var gBox = document.querySelector('input.regex-flag[value="g"]');
        if (gBox) gBox.checked = true;
        render();
      });
    }
    var clearBtn = byId("regex-clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        patternEl.value = "";
        if (textEl) textEl.value = "";
        if (repEl) repEl.value = "";
        dropWorker();
        showEmpty();
        try { patternEl.focus(); } catch (e) {}
      });
    }
    render();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initRegex);
  } else {
    initRegex();
  }
})();
