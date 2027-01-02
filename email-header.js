/* =========================================================
   이메일 헤더 분석기 — email-header.js
   바닐라 JS · 100% 브라우저 로컬 처리 · 서버 전송 0
   - 입력: .eml 파일 또는 원문 헤더 붙여넣기
   - 해석: 헤더 펼침(unfold) → SPF/DKIM/DMARC 판정(Authentication-Results·Received-SPF) →
           Received 홉 경로·홉 간 지연 시간 → 발신 IP·Reply-To/Return-Path 불일치·
           표시 이름 위장 등 위험 포인트 → 요약 복사
   - 판정 데이터가 헤더에 없으면 "판정 없음"으로 표시하며 추측하지 않는다.
   ========================================================= */
(function (root) {
  "use strict";

  var MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function splitHeaderAndBody(raw) {
    var s = String(raw == null ? "" : raw).replace(/\r\n?/g, "\n");
    var m = s.match(/\n[ \t]*\n/);
    if (!m) return { head: s, bodyIgnored: false };
    var rest = s.slice(m.index + m[0].length);
    return { head: s.slice(0, m.index), bodyIgnored: rest.trim().length > 0 };
  }

  /* 헤더 블록 파싱: "이름: 값" 줄과 공백/탭으로 시작하는 접힌(continuation) 줄을 합친다 */
  function parseHeaders(head) {
    var lines = String(head == null ? "" : head).replace(/\r\n?/g, "\n").split("\n");
    var headers = [];
    var invalid = 0;
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line === "") continue;
      if (/^[ \t]/.test(line)) {
        if (headers.length) headers[headers.length - 1].value += " " + line.trim();
        else invalid++;
        continue;
      }
      var idx = line.indexOf(":");
      if (idx > 0 && /^[!-9;-~]+$/.test(line.slice(0, idx))) {
        headers.push({ name: line.slice(0, idx).trim(), lower: line.slice(0, idx).trim().toLowerCase(), value: line.slice(idx + 1).trim() });
      } else {
        invalid++;
      }
    }
    return { headers: headers, invalid: invalid };
  }

  function parseMailDate(text) {
    if (!text) return null;
    var s = String(text).replace(/\([^)]*\)/g, " ");
    var m = s.match(/(\d{1,2})\s+([A-Za-z]{3})\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([+-]\d{4}|GMT|UTC|UT|Z)?/i);
    if (!m) return null;
    var mon = MONTHS[m[2].toLowerCase()];
    if (mon === undefined) return null;
    var day = parseInt(m[1], 10);
    var year = parseInt(m[3], 10);
    if (year < 100) year += year < 50 ? 2000 : 1900;
    var hh = parseInt(m[4], 10);
    var mm = parseInt(m[5], 10);
    var ss = m[6] ? parseInt(m[6], 10) : 0;
    var tz = m[7] || "+0000";
    var offsetMin = 0;
    if (/^[+-]\d{4}$/.test(tz)) {
      var sign = tz.charAt(0) === "-" ? -1 : 1;
      offsetMin = sign * (parseInt(tz.slice(1, 3), 10) * 60 + parseInt(tz.slice(3, 5), 10));
    }
    var utc = Date.UTC(year, mon, day, hh, mm, ss) - offsetMin * 60000;
    return isNaN(utc) ? null : utc;
  }

  function parseReceived(value) {
    var v = String(value || "");
    var res = { fromHost: "", fromIp: "", byHost: "", proto: "", dateText: "", time: null };
    var fm = v.match(/\bfrom\s+([^\s(;]+)/i);
    if (fm) res.fromHost = fm[1].replace(/[,;.]+$/, "");
    var ipm = v.match(/\[([0-9a-fA-F:.]+)\]/);
    if (ipm) res.fromIp = ipm[1];
    else {
      var ipOnly = v.match(/\bfrom\s+[^\s(]+\s+\(?(\d{1,3}(?:\.\d{1,3}){3})\)?/i);
      if (ipOnly) res.fromIp = ipOnly[1];
    }
    var bm = v.match(/\bby\s+([^\s(;]+)/i);
    if (bm) res.byHost = bm[1].replace(/[,;.]+$/, "");
    var pm = v.match(/\bwith\s+([^\s(;]+)/i);
    if (pm) res.proto = pm[1].replace(/[,;.]+$/, "");
    var semi = v.lastIndexOf(";");
    if (semi !== -1) {
      res.dateText = v.slice(semi + 1).trim();
      res.time = parseMailDate(res.dateText);
    }
    return res;
  }

  function decodeMimeWords(s) {
    var str = String(s == null ? "" : s);
    if (typeof atob !== "function") return str;
    try {
      return str.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, function (all, charset, enc, text) {
        try {
          var bytes = [];
          if (enc.toUpperCase() === "B") {
            var bin = atob(text);
            for (var i = 0; i < bin.length; i++) bytes.push(bin.charCodeAt(i));
          } else {
            var q = text.replace(/_/g, " ");
            for (var j = 0; j < q.length; j++) {
              if (q.charAt(j) === "=" && /^[0-9A-Fa-f]{2}$/.test(q.slice(j + 1, j + 3))) {
                bytes.push(parseInt(q.slice(j + 1, j + 3), 16));
                j += 2;
              } else {
                bytes.push(q.charCodeAt(j) & 255);
              }
            }
          }
          var pct = "";
          for (var k = 0; k < bytes.length; k++) pct += "%" + (bytes[k] < 16 ? "0" : "") + bytes[k].toString(16);
          return decodeURIComponent(pct);
        } catch (e) {
          return all;
        }
      });
    } catch (e) {
      return str;
    }
  }

  function parseMailbox(value) {
    var s = String(value == null ? "" : value).trim();
    var address = "";
    var name = "";
    var m = s.match(/<([^<>]+)>\s*$/);
    if (m) {
      address = m[1].trim();
      name = s.slice(0, m.index).trim().replace(/^"|"$/g, "").trim();
    } else {
      var am = s.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
      if (am) {
        address = am[0];
        name = s.replace(am[0], "").replace(/[<>()"']/g, "").trim();
      }
    }
    var at = address.lastIndexOf("@");
    var domain = at !== -1 ? address.slice(at + 1).toLowerCase() : "";
    return { raw: s, name: decodeMimeWords(name), address: address.toLowerCase(), domain: domain, hasAddress: !!address };
  }

  function baseDomain(domain) {
    var d = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!d) return "";
    var parts = d.split(".");
    if (parts.length <= 2) return d;
    var last2 = parts.slice(-2).join(".");
    if (/^(co|or|go|ac|ne|re|pe|ms)\.(kr|jp|cn|uk|au|nz)$/.test(last2) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return last2;
  }

  var AUTH_TONE = {
    pass: { tone: "pass", label: "통과" },
    none: { tone: "none", label: "검사 안 됨" },
    neutral: { tone: "warn", label: "중립" },
    softfail: { tone: "fail", label: "소프트 실패" },
    fail: { tone: "fail", label: "실패" },
    permerror: { tone: "fail", label: "영구 오류" },
    temperror: { tone: "warn", label: "일시 오류" }
  };

  function authTone(result) {
    if (!result) return { key: "missing", tone: "none", label: "판정 정보 없음" };
    var r = String(result).toLowerCase();
    var t = AUTH_TONE[r];
    if (t) return { key: r, tone: t.tone, label: t.label + " (" + r + ")" };
    return { key: r, tone: "warn", label: r };
  }

  function collectAuth(headers) {
    var authHeaders = headers.filter(function (h) { return h.lower === "authentication-results"; });
    var spfHeaders = headers.filter(function (h) { return h.lower === "received-spf"; });
    function pick(key) {
      var out = [];
      authHeaders.forEach(function (h) {
        var re = new RegExp("(?:^|[;\\s(])" + key + "\\s*=\\s*([A-Za-z]+)", "gi");
        var m;
        while ((m = re.exec(h.value)) !== null) out.push({ result: m[1].toLowerCase(), source: h.value });
      });
      return out;
    }
    function detailFrom(values, field) {
      var re = new RegExp(field + "\\s*=\\s*([^\\s;()]+)", "i");
      for (var i = 0; i < values.length; i++) {
        var m = re.exec(values[i].source || "");
        if (m) return m[1];
      }
      return "";
    }
    function choose(list) {
      if (!list.length) return "";
      var order = ["fail", "permerror", "softfail", "temperror", "pass", "neutral", "none"];
      for (var o = 0; o < order.length; o++) {
        for (var i = 0; i < list.length; i++) if (list[i].result === order[o]) return list[i].result;
      }
      return list[0].result;
    }

    var spfList = pick("spf");
    if (!spfList.length && spfHeaders.length) {
      spfHeaders.forEach(function (h) {
        var m = h.value.match(/^\s*([A-Za-z]+)/);
        if (m) spfList.push({ result: m[1].toLowerCase(), source: h.value });
      });
    }
    var dkimList = pick("dkim");
    var dmarcList = pick("dmarc");

    var spfResult = choose(spfList);
    var dkimResult = choose(dkimList);
    var dmarcResult = choose(dmarcList);

    var dkimSigDomains = [];
    headers.filter(function (h) { return h.lower === "dkim-signature"; }).forEach(function (h) {
      var dm = h.value.match(/\bd\s*=\s*([^;\s]+)/i);
      if (dm && dkimSigDomains.indexOf(dm[1].toLowerCase()) === -1) dkimSigDomains.push(dm[1].toLowerCase());
    });

    return {
      hasAuthResults: authHeaders.length > 0,
      spf: { result: spfResult, list: spfList, mailfrom: detailFrom(spfList, "smtp\\.mailfrom") },
      dkim: { result: dkimResult, list: dkimList, headerD: detailFrom(dkimList, "header\\.d"), sigDomains: dkimSigDomains },
      dmarc: { result: dmarcResult, list: dmarcList, headerFrom: detailFrom(dmarcList, "header\\.from") }
    };
  }

  function fmtDuration(ms) {
    var neg = ms < 0;
    var abs = Math.abs(ms);
    var s = abs / 1000;
    var text;
    if (s < 1) text = Math.round(abs) + "밀리초";
    else if (s < 60) text = (Math.round(s * 10) / 10) + "초";
    else if (s < 3600) text = Math.floor(s / 60) + "분 " + Math.round(s % 60) + "초";
    else text = Math.floor(s / 3600) + "시간 " + Math.floor((s % 3600) / 60) + "분";
    return (neg ? "-" : "") + text;
  }

  function analyzeHeader(raw) {
    var input = String(raw == null ? "" : raw);
    if (!input.trim()) return { ok: false, error: "이메일 헤더 원문을 붙여넣거나 .eml 파일을 선택하세요." };
    var split = splitHeaderAndBody(input);
    var parsed = parseHeaders(split.head);
    var headers = parsed.headers;
    if (!headers.length) {
      return { ok: false, error: "이메일 헤더 형식이 아닙니다. 'From: 값' 형태의 헤더 줄을 붙여넣어 주세요." };
    }

    function getAll(name) {
      var out = [];
      for (var i = 0; i < headers.length; i++) if (headers[i].lower === name) out.push(headers[i].value);
      return out;
    }
    function first(name) { var a = getAll(name); return a.length ? a[0] : ""; }

    var fromList = getAll("from");
    var from = parseMailbox(fromList[0] || "");
    var replyToList = getAll("reply-to");
    var replyTo = parseMailbox(replyToList[0] || "");
    var returnPath = parseMailbox(first("return-path"));
    var subject = decodeMimeWords(first("subject"));
    var messageId = first("message-id");
    var dateRaw = first("date");
    var dateTime = parseMailDate(dateRaw);
    var to = decodeMimeWords(first("to"));

    var auth = collectAuth(headers);
    var spfState = authTone(auth.spf.result);
    var dkimState = authTone(auth.dkim.result);
    var dmarcState = authTone(auth.dmarc.result);

    // Received 홉: 원문에서 위쪽이 가장 최근 → 시간순(아래 → 위)으로 뒤집는다
    var receivedRaw = getAll("received");
    var hopsTopDown = receivedRaw.map(parseReceived);
    var hops = hopsTopDown.slice().reverse();
    for (var hi = 0; hi < hops.length; hi++) {
      hops[hi].order = hi + 1;
      hops[hi].delayMs = null;
      if (hi > 0 && hops[hi].time !== null && hops[hi - 1].time !== null) {
        hops[hi].delayMs = hops[hi].time - hops[hi - 1].time;
      }
    }
    var timed = hops.filter(function (h) { return h.time !== null; });
    var totalMs = timed.length >= 2 ? timed[timed.length - 1].time - timed[0].time : null;
    var maxDelay = null;
    var minDelay = null;
    for (var di = 0; di < hops.length; di++) {
      var d = hops[di].delayMs;
      if (d === null) continue;
      if (maxDelay === null || d > maxDelay) maxDelay = d;
      if (minDelay === null || d < minDelay) minDelay = d;
    }

    var risks = [];
    function addRisk(sev, title, detail) { risks.push({ sev: sev, title: title, detail: detail }); }

    // --- SPF ---
    if (spfState.key === "fail" || spfState.key === "permerror") {
      addRisk("high", "SPF 실패", "발신 서버(IP)가 From 도메인의 SPF 허용 목록에 없습니다. " + (auth.spf.mailfrom ? "mailfrom=" + auth.spf.mailfrom : ""));
    } else if (spfState.key === "softfail") {
      addRisk("medium", "SPF 소프트 실패", "발신 서버가 SPF 허용 목록 밖으로 의심되지만 거부되지는 않았습니다. " + (auth.spf.mailfrom ? "mailfrom=" + auth.spf.mailfrom : ""));
    } else if (spfState.key === "temperror") {
      addRisk("medium", "SPF 일시 오류", "수신 서버가 SPF 조회 중 일시 오류를 만났습니다.");
    } else if (spfState.key === "missing") {
      addRisk("low", "SPF 판정 정보 없음", "Authentication-Results·Received-SPF 헤더가 없어 SPF 결과를 확인할 수 없습니다.");
    } else if (spfState.key === "none") {
      addRisk("low", "SPF 검사 안 됨", "도메인에 SPF 레코드가 없거나 수신 서버가 검사하지 않았습니다.");
    }

    // --- DKIM ---
    if (dkimState.key === "fail" || dkimState.key === "permerror") {
      addRisk("high", "DKIM 실패", "서명 검증에 실패했습니다. 본문·헤더가 변조되었거나 서명 키가 맞지 않습니다.");
    } else if (dkimState.key === "missing") {
      if (auth.dkim.sigDomains.length) {
        addRisk("low", "DKIM 서명 있음 · 판정 헤더 없음", "DKIM-Signature 헤더(d=" + auth.dkim.sigDomains.join(", ") + ")는 있으나 수신 서버의 dkim= 판정 결과가 없습니다.");
      } else {
        addRisk("low", "DKIM 서명 없음", "DKIM-Signature 헤더와 dkim= 판정 결과가 없습니다.");
      }
    } else if (dkimState.key === "none") {
      addRisk("low", "DKIM 검사 안 됨", "dkim=none — 수신 서버가 DKIM 검사를 하지 않았거나 서명이 없습니다.");
    } else if (dkimState.key === "pass" && auth.dkim.headerD && from.domain && baseDomain(auth.dkim.headerD) !== baseDomain(from.domain)) {
      addRisk("medium", "DKIM 서명 도메인 불일치", "서명 도메인(" + auth.dkim.headerD + ")이 From 도메인(" + from.domain + ")과 다릅니다. 대행 발송(메일 서비스)일 수 있으니 내용을 확인하세요.");
    } else if (dkimState.key === "pass" && auth.dkim.sigDomains.length && from.domain && baseDomain(auth.dkim.sigDomains[0]) !== baseDomain(from.domain)) {
      addRisk("medium", "DKIM 서명 도메인 불일치", "서명 도메인(" + auth.dkim.sigDomains[0] + ")이 From 도메인(" + from.domain + ")과 다릅니다.");
    }

    // --- DMARC ---
    if (dmarcState.key === "fail" || dmarcState.key === "permerror") {
      addRisk("high", "DMARC 실패", "From 도메인의 DMARC 정책을 통과하지 못했습니다. 스푸핑 가능성이 높습니다.");
    } else if (dmarcState.key === "missing") {
      addRisk("low", "DMARC 판정 정보 없음", "dmarc= 판정 결과 헤더가 없습니다.");
    } else if (dmarcState.key === "none") {
      addRisk("low", "DMARC 검사 안 됨", "도메인에 DMARC 레코드가 없거나 검사되지 않았습니다(dmarc=none).");
    }

    // --- 발신자 헤더 일치 여부 ---
    if (!from.hasAddress) {
      addRisk("medium", "From 헤더 없음/형식 오류", "보낸 사람(From) 주소를 해석할 수 없습니다.");
    }
    if (fromList.length > 1) {
      addRisk("high", "From 헤더 중복", "From 헤더가 " + fromList.length + "개 있습니다. 표시되는 주소와 실제 발신자가 다를 수 있습니다.");
    }
    if (replyTo.hasAddress && from.hasAddress && baseDomain(replyTo.domain) !== baseDomain(from.domain)) {
      addRisk("medium", "Reply-To 도메인 불일치", "답장 주소(" + replyTo.address + ")가 보낸 사람 도메인(" + from.domain + ")과 다릅니다. 답장이 다른 곳으로 갈 수 있습니다.");
    }
    if (returnPath.hasAddress && from.hasAddress && baseDomain(returnPath.domain) !== baseDomain(from.domain)) {
      addRisk("medium", "Return-Path 도메인 불일치", "반송 주소(" + returnPath.domain + ")가 보낸 사람 도메인(" + from.domain + ")과 다릅니다.");
    }
    if (from.name && /@/.test(from.name)) {
      var nameAddr = from.name.match(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
      if (nameAddr && baseDomain(nameAddr[1]) !== baseDomain(from.domain)) {
        addRisk("medium", "표시 이름에 다른 이메일 주소", "표시 이름에 든 주소(" + nameAddr[0] + ")가 실제 From 주소(" + from.address + ")와 다릅니다.");
      }
    }
    if (auth.hasAuthResults && !auth.spf.result && !auth.dkim.result && !auth.dmarc.result) {
      addRisk("low", "인증 결과 헤더 비어 있음", "Authentication-Results 헤더는 있으나 spf·dkim·dmarc 결과가 없습니다.");
    }

    // --- Received ---
    if (!receivedRaw.length) {
      addRisk("low", "Received 헤더 없음", "수신 서버가 남긴 경로 기록(Received)이 없습니다. 원문 헤더 전체를 붙여넣었는지 확인하세요.");
    }
    if (minDelay !== null && minDelay < -60000) {
      addRisk("medium", "홉 시간 역전", "Received 홉의 시간이 거꾸로 기록되었습니다(" + fmtDuration(minDelay) + "). 헤더가 조작되었을 수 있습니다.");
    }
    if (maxDelay !== null && maxDelay > 300000) {
      addRisk("low", "홉 간 지연 큼", "홉 사이 지연이 최대 " + fmtDuration(maxDelay) + "입니다. 일시적인 지연일 수 있습니다.");
    }
    if (!dateRaw) {
      addRisk("low", "Date 헤더 없음", "발송 시각(Date) 헤더가 없습니다.");
    }

    var highs = risks.filter(function (r) { return r.sev === "high"; }).length;
    var mediums = risks.filter(function (r) { return r.sev === "medium"; }).length;
    var level;
    if (highs > 0) level = { key: "high", emoji: "🔴", label: "높음", desc: "인증 실패·헤더 불일치가 확인되었습니다. 첨부·링크를 열지 말고 공식 창구로 확인하세요." };
    else if (mediums > 0) level = { key: "caution", emoji: "🟡", label: "주의", desc: "의심스러운 불일치가 있습니다. 발신자·링크·첨부를 공식 경로로 다시 확인하세요." };
    else level = { key: "low", emoji: "🟢", label: "낮음", desc: "확인된 위험 포인트가 적습니다. 다만 헤더만으로 안전을 보장하지는 않습니다." };

    var summaryLines = [
      "[모두닷 이메일 헤더 분석 요약]",
      "보낸 사람: " + (from.hasAddress ? (from.name ? from.name + " <" + from.address + ">" : from.address) : "(해석 불가)"),
      "Reply-To: " + (replyTo.hasAddress ? replyTo.address : "(없음)"),
      "Return-Path: " + (returnPath.hasAddress ? returnPath.address : "(없음)"),
      "제목: " + (subject || "(없음)"),
      "SPF: " + spfState.key + " · DKIM: " + dkimState.key + " · DMARC: " + dmarcState.key,
      "Received 홉: " + hops.length + "개" + (totalMs !== null ? " · 총 지연: " + fmtDuration(totalMs) : ""),
      "판정: " + level.emoji + " " + level.label + " (위험 포인트 " + risks.length + "건: 높음 " + highs + " · 주의 " + mediums + ")"
    ];
    if (risks.length) {
      risks.forEach(function (r) {
        summaryLines.push("- [" + (r.sev === "high" ? "높음" : r.sev === "medium" ? "주의" : "참고") + "] " + r.title + " — " + r.detail);
      });
    }
    summaryLines.push("※ 헤더에 적힌 값과 수신 서버의 인증 결과 헤더를 정리한 참고 자료입니다. 이 메일의 안전을 보장하지 않습니다.");

    return {
      ok: true,
      error: "",
      headers: headers,
      bodyIgnored: split.bodyIgnored,
      invalidLines: parsed.invalid,
      key: {
        from: from,
        replyTo: replyTo,
        returnPath: returnPath,
        to: to,
        subject: subject,
        messageId: messageId,
        dateRaw: dateRaw,
        dateTime: dateTime
      },
      auth: auth,
      spfState: spfState,
      dkimState: dkimState,
      dmarcState: dmarcState,
      hops: hops,
      totalMs: totalMs,
      maxDelay: maxDelay,
      risks: risks,
      level: level,
      summary: summaryLines.join("\n")
    };
  }

  function fmtTimeKst(ms) {
    if (ms === null || ms === undefined) return "";
    var d = new Date(ms + 9 * 3600000);
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getUTCFullYear() + "-" + p(d.getUTCMonth() + 1) + "-" + p(d.getUTCDate()) + " " +
      p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds()) + " (KST)";
  }

  root.EmailHeaderCore = {
    analyzeHeader: analyzeHeader,
    parseHeaders: parseHeaders,
    parseMailbox: parseMailbox,
    parseMailDate: parseMailDate,
    parseReceived: parseReceived,
    baseDomain: baseDomain,
    authTone: authTone,
    decodeMimeWords: decodeMimeWords,
    fmtDuration: fmtDuration,
    fmtTimeKst: fmtTimeKst,
    escapeHtml: escapeHtml
  };
  if (typeof module !== "undefined" && module.exports) module.exports = root.EmailHeaderCore;

  /* =========================================================
     UI (브라우저에서만 실행)
     ========================================================= */
  if (typeof document === "undefined") return;

  /* 샘플 헤더: 실제 주소·IP는 쓰지 않고 example.com / 문서용 IP(RFC 5737)만 사용한다. */
  var SAMPLES = {
    normal: [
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
    ].join("\n"),
    bad: [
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
    ].join("\n")
  };

  function byId(id) { return document.getElementById(id); }
  function setText(id, text) { var el = byId(id); if (el) el.textContent = text; }
  function esc(s) { return escapeHtml(s); }

  function sevLabel(sev) { return sev === "high" ? "높음" : sev === "medium" ? "주의" : "참고"; }

  function renderAuthBadge(prefix, state, detail) {
    var box = byId("eh-auth-" + prefix);
    if (!box) return;
    box.setAttribute("data-tone", state.tone);
    var val = box.querySelector(".eh-auth-state");
    if (val) val.textContent = state.label;
    var det = box.querySelector(".eh-auth-detail");
    if (det) det.textContent = detail || "";
  }

  function initEmailHeader() {
    var input = byId("eh-input");
    var resultEl = byId("eh-result");
    if (!input || !resultEl) return;
    var debounce = null;

    function render() {
      var raw = input.value || "";
      var emptyEl = byId("eh-empty");
      if (!raw.trim()) {
        resultEl.hidden = true;
        if (emptyEl) emptyEl.hidden = false;
        setText("eh-error", "");
        return;
      }
      var r = EmailHeaderCore.analyzeHeader(raw);
      if (!r.ok) {
        resultEl.hidden = true;
        if (emptyEl) emptyEl.hidden = true;
        setText("eh-error", r.error || "헤더를 분석하지 못했습니다.");
        return;
      }
      if (emptyEl) emptyEl.hidden = true;
      setText("eh-error", "");
      resultEl.hidden = false;
      resultEl.setAttribute("data-level", r.level.key);

      var lv = byId("eh-level");
      if (lv) lv.setAttribute("data-level", r.level.key);
      setText("eh-level-text", r.level.emoji + " " + r.level.label);
      setText("eh-level-desc", r.level.desc);

      renderAuthBadge("spf", r.spfState, r.auth.spf.mailfrom ? "mailfrom=" + r.auth.spf.mailfrom : "");
      renderAuthBadge("dkim", r.dkimState,
        r.auth.dkim.headerD ? "header.d=" + r.auth.dkim.headerD :
          (r.auth.dkim.sigDomains.length ? "서명 d=" + r.auth.dkim.sigDomains.join(", ") : ""));
      renderAuthBadge("dmarc", r.dmarcState, r.auth.dmarc.headerFrom ? "header.from=" + r.auth.dmarc.headerFrom : "");

      var from = r.key.from;
      var kv = [
        ["보낸 사람 (From)", from.hasAddress ? ((from.name ? from.name + " · " : "") + from.address) : "(해석 불가)"],
        ["답장 주소 (Reply-To)", r.key.replyTo.hasAddress ? r.key.replyTo.address : "(없음)"],
        ["반송 주소 (Return-Path)", r.key.returnPath.hasAddress ? r.key.returnPath.address : "(없음)"],
        ["받는 사람 (To)", r.key.to || "(없음)"],
        ["제목", r.key.subject || "(없음)"],
        ["Message-ID", r.key.messageId || "(없음)"],
        ["발송 시각 (Date)", r.key.dateRaw ? (r.key.dateRaw + (r.key.dateTime !== null ? " → " + EmailHeaderCore.fmtTimeKst(r.key.dateTime) : "")) : "(없음)"]
      ];
      var kvEl = byId("eh-summary");
      if (kvEl) {
        kvEl.innerHTML = kv.map(function (row) {
          return '<div class="eh-kv"><span class="eh-k">' + esc(row[0]) + '</span><span class="eh-v">' + esc(row[1]) + "</span></div>";
        }).join("");
      }

      // Received 타임라인
      var tl = byId("eh-timeline");
      if (tl) {
        if (!r.hops.length) {
          tl.innerHTML = '<li class="eh-hop eh-hop-empty">Received 헤더가 없습니다. 원문 헤더 전체를 붙여넣었는지 확인하세요.</li>';
        } else {
          tl.innerHTML = r.hops.map(function (h, i) {
            var delay = h.delayMs === null ? "시간 미상" : (i === 0 ? "시작" : "+" + EmailHeaderCore.fmtDuration(h.delayMs));
            var delayCls = h.delayMs !== null && h.delayMs < -60000 ? " is-bad" : (h.delayMs !== null && h.delayMs > 300000 ? " is-warn" : "");
            return '<li class="eh-hop">' +
              '<div class="eh-hop-head"><span class="eh-hop-no">' + h.order + '</span>' +
              '<span class="eh-hop-route">' + esc(h.fromHost || "(발신 호스트 미상)") +
              (h.fromIp ? ' <span class="eh-ip">[' + esc(h.fromIp) + "]</span>" : "") +
              ' <span class="eh-arrow">→</span> ' + esc(h.byHost || "(수신 호스트 미상)") + "</span>" +
              '<span class="eh-hop-delay' + delayCls + '">' + esc(delay) + "</span></div>" +
              '<div class="eh-hop-meta">' + (h.proto ? "프로토콜 " + esc(h.proto) + " · " : "") +
              (h.time !== null ? esc(EmailHeaderCore.fmtTimeKst(h.time)) : esc(h.dateText || "시각 헤더 없음")) + "</div></li>";
          }).join("");
        }
      }
      setText("eh-timeline-meta", r.hops.length
        ? "홉 " + r.hops.length + "개" + (r.totalMs !== null ? " · 최초→최종 총 지연 " + EmailHeaderCore.fmtDuration(r.totalMs) : " · 시각 정보 부족으로 총 지연 계산 불가")
        : "홉 정보 없음");

      // 위험 포인트
      var riskEl = byId("eh-risks");
      if (riskEl) {
        if (!r.risks.length) {
          riskEl.innerHTML = '<li class="eh-risk eh-ok">확인된 위험 포인트가 없습니다. 그래도 모르는 첨부·링크는 열지 말고 공식 경로로 확인하세요.</li>';
        } else {
          riskEl.innerHTML = r.risks.map(function (x) {
            return '<li class="eh-risk is-' + x.sev + '"><span class="badge ' + (x.sev === "high" ? "high" : x.sev === "medium" ? "medium" : "local") + '">' +
              esc(sevLabel(x.sev)) + '</span> <strong>' + esc(x.title) + "</strong> — " + esc(x.detail) + "</li>";
          }).join("");
        }
      }

      // 파싱된 헤더 전체
      var hdrEl = byId("eh-headers");
      if (hdrEl) {
        hdrEl.innerHTML = r.headers.map(function (h) {
          return "<tr><th>" + esc(h.name) + "</th><td>" + esc(h.value) + "</td></tr>";
        }).join("");
      }
      setText("eh-headers-count", "파싱된 헤더 " + r.headers.length + "줄" +
        (r.invalidLines ? " · 헤더로 보지 않은 줄 " + r.invalidLines : "") +
        (r.bodyIgnored ? " · 본문은 분석에서 제외" : ""));

      setText("eh-summary-text", r.summary);
    }

    function schedule() {
      if (debounce) clearTimeout(debounce);
      debounce = setTimeout(render, 180);
    }

    input.addEventListener("input", schedule);
    var btn = byId("eh-analyze");
    if (btn) btn.addEventListener("click", render);
    var clearBtn = byId("eh-clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        input.value = "";
        var f = byId("eh-file");
        if (f) f.value = "";
        setText("eh-file-info", "");
        render();
        try { input.focus(); } catch (e) {}
      });
    }
    var sNormal = byId("eh-sample-normal");
    if (sNormal) sNormal.addEventListener("click", function () { input.value = SAMPLES.normal; render(); });
    var sBad = byId("eh-sample-bad");
    if (sBad) sBad.addEventListener("click", function () { input.value = SAMPLES.bad; render(); });

    var fileEl = byId("eh-file");
    if (fileEl) {
      fileEl.addEventListener("change", function () {
        var file = fileEl.files && fileEl.files[0];
        if (!file) return;
        if (file.size > 2 * 1024 * 1024) {
          setText("eh-file-info", "파일이 2MB를 넘습니다. 헤더 부분만 복사해 붙여넣어 주세요.");
          return;
        }
        setText("eh-file-info", file.name + " (" + file.size.toLocaleString() + "바이트) 불러오는 중…");
        var reader = new FileReader();
        reader.onload = function () {
          input.value = String(reader.result || "");
          setText("eh-file-info", file.name + " (" + file.size.toLocaleString() + "바이트) 내용을 불러왔습니다. 파일은 서버로 전송되지 않습니다.");
          render();
        };
        reader.onerror = function () { setText("eh-file-info", "파일을 읽지 못했습니다."); };
        reader.readAsText(file);
      });
    }
    render();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initEmailHeader);
  } else {
    initEmailHeader();
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
