/* =========================================================
   피싱 문자·의심 링크 즉시 진단기 — phishing.js
   바닐라 JS · 외부 요청/서버 전송 0 · 링크 실제 접속 절대 금지
   - 입력: 카톡·문자 문구 또는 URL (정적 패턴 분석만 수행)
   - 탐지: 퓨니코드·IP URL·비표준 포트·과도한 서브도메인·@ 트릭·
           단축 URL·사칭 키워드/도메인 불일치·유사 도메인(typosquatting)·
           긴급 압박 문구·apk/원격 앱 설치·전화번호/계좌 패턴
   - 출력: 위험 점수(0~100)·신호등(🟢/🟡/🔴)·탐지 사유·행동 가이드·요약 복사
   - 법적/보안적 단정 금지: "정적 패턴 기반 참고 판정" 명시
   ========================================================= */
(function (root) {
  "use strict";

  var OFFICIAL_GROUPS = [
    {
      id: "prosecution", name: "검찰",
      keywords: ["검찰", "검찰청", "대검찰청", "지방검찰청"],
      official: ["spo.go.kr", "prosecution.go.kr", "moj.go.kr"], gov: true
    },
    {
      id: "police", name: "경찰",
      keywords: ["경찰", "경찰청", "경찰서", "사이버수사대", "수사관"],
      official: ["police.go.kr"], gov: true
    },
    {
      id: "tax", name: "국세청",
      keywords: ["국세청", "세무서", "홈택스", "국세"],
      official: ["nts.go.kr", "hometax.go.kr"], gov: true
    },
    {
      id: "fine", name: "과태료·범칙금",
      keywords: ["과태료", "범칙금", "교통범칙금"],
      official: [], gov: true
    },
    {
      id: "nhis", name: "국민건강보험",
      keywords: ["국민건강보험", "건강보험공단", "건강보험", "NHIS"],
      official: ["nhis.or.kr"], gov: false
    },
    {
      id: "delivery", name: "택배·배송",
      keywords: ["택배", "배송", "운송장", "소포", "집하"],
      official: ["cjlogistics.com", "lotteglogis.com", "hanjin.co.kr", "epost.go.kr", "ilogen.com", "kdexp.com", "coupang.com"], gov: false
    },
    {
      id: "kb", name: "KB국민은행·KB",
      keywords: ["KB국민은행", "국민은행", "KB카드", "KB증권", "KB손해보험", "KB저축은행"],
      official: ["kbstar.com", "kbfg.com", "kbcard.com", "kbsec.com", "kbinsure.co.kr"], gov: false
    },
    {
      id: "shinhan", name: "신한은행·신한카드",
      keywords: ["신한은행", "신한카드", "신한투자증권", "신한"],
      official: ["shinhan.com", "shinhancard.com", "shinhansec.com"], gov: false
    },
    {
      id: "woori", name: "우리은행·우리카드",
      keywords: ["우리은행", "우리카드", "WOORI"],
      official: ["wooribank.com", "wooricard.com"], gov: false
    },
    {
      id: "hana", name: "하나은행·하나카드",
      keywords: ["하나은행", "하나카드", "KEB하나은행"],
      official: ["hanabank.com", "hanacard.co.kr"], gov: false
    },
    {
      id: "kakaobank", name: "카카오뱅크·카카오페이",
      keywords: ["카카오뱅크", "카카오페이"],
      official: ["kakaobank.com", "kakaopay.com", "kakao.com"], gov: false
    },
    {
      id: "nh", name: "농협·NH",
      keywords: ["농협은행", "농협", "NH농협", "NH카드"],
      official: ["nhbank.com", "nonghyup.com", "nonghyupcard.com"], gov: false
    },
    {
      id: "ibk", name: "기업은행·IBK",
      keywords: ["기업은행", "IBK"],
      official: ["ibk.co.kr"], gov: false
    },
    {
      id: "toss", name: "토스뱅크·토스증권",
      keywords: ["토스뱅크", "토스증권"],
      official: ["tossbank.com", "toss.im", "tossinvest.com"], gov: false
    },
    {
      id: "epost", name: "우체국",
      keywords: ["우체국", "우체국택배"],
      official: ["epost.go.kr"], gov: false
    },
    {
      id: "gov24", name: "정부24·행정안전부",
      keywords: ["정부24", "행정안전부"],
      official: ["gov.kr", "g24.go.kr"], gov: true
    },
    {
      id: "samsungcard", name: "삼성카드",
      keywords: ["삼성카드"],
      official: ["samsungcard.com"], gov: false
    },
    {
      id: "hyundaicard", name: "현대카드",
      keywords: ["현대카드"],
      official: ["hyundaicard.com"], gov: false
    },
    {
      id: "lottecard", name: "롯데카드",
      keywords: ["롯데카드"],
      official: ["lottecard.co.kr"], gov: false
    },
    {
      id: "bccard", name: "BC카드",
      keywords: ["BC카드"],
      official: ["bccard.com"], gov: false
    }
  ];

  var KNOWN_LEGIT_DOMAINS = (function () {
    var map = {
      "kakaocorp.com": 1, "naver.com": 1, "daum.net": 1, "google.com": 1,
      "apple.com": 1, "microsoft.com": 1, "github.com": 1, "modudot.com": 1
    };
    OFFICIAL_GROUPS.forEach(function (g) {
      g.official.forEach(function (d) { map[d] = 1; });
    });
    return map;
  })();

  var BRAND_TOKENS = [
    "kbstar", "kbcard", "kbfg", "shinhan", "shinhancard", "shinhansec",
    "wooribank", "wooricard", "hanabank", "hanacard", "kakaobank", "kakaopay",
    "nhbank", "nonghyup", "ibk", "epost", "koreapost", "hometax", "prosecution",
    "nhis", "gov24", "samsungcard", "hyundaicard", "lottecard", "bccard",
    "cjlogistics", "lotteglogis", "hanjin", "ilogen", "kdexp", "coupang",
    "prosecutor", "koreapost", "postoffice",
    "kb", "nh", "spo", "nts", "hana", "woori", "kakao"
  ];

  var SHORTENERS = {
    "bit.ly": 1, "tinyurl.com": 1, "t.co": 1, "me2.do": 1, "han.gl": 1, "vo.la": 1,
    "goo.gl": 1, "is.gd": 1, "ow.ly": 1, "buff.ly": 1, "adf.ly": 1, "rebrand.ly": 1,
    "cutt.ly": 1, "s.id": 1, "url.kr": 1, "durl.me": 1, "kko.to": 1, "buly.kr": 1,
    "link.kakao.com": 1, "abr.ge": 1, "shrturl.com": 1, "tiny.cc": 1, "rb.gy": 1,
    "bitly.com": 1, "inturl.co.kr": 1
  };

  var SUSPICIOUS_TLDS = {
    "xyz": 1, "top": 1, "click": 1, "shop": 1, "site": 1, "online": 1, "live": 1,
    "icu": 1, "buzz": 1, "vip": 1, "work": 1, "rest": 1, "cam": 1, "monster": 1,
    "quest": 1, "bond": 1, "tk": 1, "ml": 1, "ga": 1, "cf": 1, "gq": 1, "cfd": 1,
    "sbs": 1, "cyou": 1, "lat": 1, "autos": 1, "beauty": 1, "hair": 1, "skin": 1,
    "makeup": 1, "zip": 1, "mov": 1, "foo": 1, "bar": 1, "pw": 1, "loan": 1,
    "credit": 1, "deals": 1, "date": 1, "review": 1, "stream": 1, "download": 1,
    "racing": 1, "win": 1, "bid": 1, "party": 1, "trade": 1, "webcam": 1,
    "science": 1, "accountant": 1, "cricket": 1, "faith": 1, "gdn": 1, "kim": 1,
    "men": 1, "ninja": 1, "pub": 1, "ren": 1
  };

  var KNOWN_TLDS = (function () {
    var map = {
      "com": 1, "net": 1, "org": 1, "edu": 1, "gov": 1, "mil": 1, "int": 1,
      "info": 1, "biz": 1, "name": 1, "pro": 1, "mobi": 1, "asia": 1, "jobs": 1,
      "travel": 1, "tel": 1, "cat": 1, "coop": 1, "aero": 1, "museum": 1, "post": 1,
      "xxx": 1, "app": 1, "dev": 1, "io": 1, "ai": 1, "co": 1, "me": 1, "tv": 1,
      "cc": 1, "store": 1, "link": 1, "life": 1, "world": 1, "today": 1, "news": 1,
      "blog": 1, "wiki": 1, "cloud": 1, "club": 1, "email": 1, "support": 1,
      "help": 1, "security": 1, "bank": 1, "finance": 1, "money": 1, "insurance": 1,
      "legal": 1, "tax": 1, "go": 1, "or": 1, "ac": 1, "ne": 1, "re": 1, "pe": 1,
      "sc": 1, "ms": 1, "k12": 1, "seoul": 1, "busan": 1, "daegu": 1, "incheon": 1,
      "gwangju": 1, "daejeon": 1, "ulsan": 1, "jeju": 1, "kr": 1, "jp": 1, "cn": 1,
      "tw": 1, "hk": 1, "sg": 1, "us": 1, "uk": 1, "de": 1, "fr": 1, "ru": 1, "su": 1,
      "ws": 1, "to": 1, "in": 1, "id": 1, "vn": 1, "th": 1, "ph": 1, "my": 1, "au": 1,
      "ca": 1, "nz": 1, "br": 1, "mx": 1, "es": 1, "it": 1, "nl": 1, "be": 1, "ch": 1,
      "at": 1, "se": 1, "no": 1, "dk": 1, "fi": 1, "pl": 1, "tr": 1, "ir": 1, "pk": 1,
      "bd": 1, "eg": 1, "sa": 1, "ae": 1, "il": 1, "za": 1, "ng": 1, "ke": 1, "ar": 1,
      "cl": 1, "hu": 1, "cz": 1, "ro": 1, "gr": 1, "pt": 1, "ie": 1, "is": 1, "lu": 1,
      "lt": 1, "lv": 1, "ee": 1, "si": 1, "sk": 1, "bg": 1, "hr": 1, "rs": 1, "ua": 1,
      "by": 1, "kz": 1, "uz": 1, "ge": 1, "am": 1, "az": 1
    };
    Object.keys(SUSPICIOUS_TLDS).forEach(function (k) { map[k] = 1; });
    return map;
  })();

  var CC_SECOND_LEVEL = {
    "co.kr": 1, "go.kr": 1, "or.kr": 1, "ac.kr": 1, "ne.kr": 1, "re.kr": 1,
    "pe.kr": 1, "co.jp": 1, "com.cn": 1, "co.uk": 1, "org.uk": 1, "com.au": 1,
    "com.br": 1, "com.tw": 1, "com.hk": 1, "com.sg": 1
  };

  var URGENT_PATTERNS = [
    { label: "계좌 동결", weight: 18, re: /계좌\s*(?:가\s*)?동결/ },
    { label: "계좌 이용 정지", weight: 16, re: /계좌.{0,6}(?:이용\s*)?정지/ },
    { label: "출석 요구", weight: 16, re: /출석\s*요구/ },
    { label: "오늘까지 미납", weight: 18, re: /오늘까지\s*미납/ },
    { label: "범죄 연루", weight: 16, re: /범죄(?:에)?\s*연루/ },
    { label: "명의 도용", weight: 14, re: /명의\s*도용/ },
    { label: "체포·소환", weight: 14, re: /(?:체포|소환)/ },
    { label: "법적 조치·고소", weight: 12, re: /(?:법적\s*조치|고소\s*예정)/ },
    { label: "인증서 재발급·비밀번호 재설정", weight: 12, re: /(?:인증서\s*(?:재)?발급|비밀번호\s*재설정)/ },
    { label: "보안등급·한도 상향", weight: 12, re: /(?:보안등급|한도)\s*상향/ },
    { label: "긴급·최후통첩", weight: 9, re: /(?:긴급|최후\s*통첩|즉시\s*(?:조치|납부|이체))/ },
    { label: "오늘 안에·금일 내", weight: 8, re: /(?:오늘\s*안에|오늘까지|금일\s*내)/ },
    { label: "본인확인·인증 요청", weight: 8, re: /(?:본인\s*확인|본인인증|인증\s*요청)/ },
    { label: "링크 클릭·접속 유도", weight: 8, re: /(?:링크\s*(?:를\s*)?클릭|아래\s*링크|접속\s*바랍니다)/ },
    { label: "환급·지원금·당첨", weight: 7, re: /(?:환급|지원금|당첨|무료\s*제공)/ },
    { label: "과태료·미납·납부", weight: 6, re: /(?:과태료|범칙금|미납(?:금)?|납부)/ },
    { label: "대출 승인·거래 정지", weight: 8, re: /(?:대출\s*승인|카드\s*정지|거래\s*정지)/ }
  ];

  var APP_INSTALL_PATTERNS = [
    { label: "apk 파일", re: /\.apk\b/i },
    { label: "apk 언급", re: /\bapk\b/i },
    { label: "원격 앱 설치", re: /원격\s*앱\s*설치/ },
    { label: "원격지원", re: /원격\s*지원|원격\s*제어/ },
    { label: "팀뷰어·애니데스크", re: /팀뷰어|애니데스크|teamviewer|anydesk|rustdesk/i },
    { label: "앱 설치 유도", re: /앱\s*설치\s*(?:후|하세요|필수|바랍니다)/ }
  ];

  /* ---------- 유틸 ---------- */
  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeDefang(s) {
    return String(s == null ? "" : s)
      .replace(/hxxp/gi, "http")
      .replace(/\[\:\/\/\]/g, "://")
      .replace(/\[:\]/g, ":")
      .replace(/\(\.\)/g, ".")
      .replace(/\[\.\]/g, ".")
      .replace(/\{\.\}/g, ".")
      .replace(/\[dot\]/gi, ".")
      .replace(/\(dot\)/gi, ".");
  }

  function registrableDomain(host) {
    var h = String(host || "").toLowerCase().replace(/\.$/, "");
    if (!h || h.charAt(0) === "[" || h.indexOf(".") === -1) return h;
    var parts = h.split(".");
    if (parts.length <= 2) return h;
    var last2 = parts.slice(-2).join(".");
    if (CC_SECOND_LEVEL[last2]) return parts.slice(-3).join(".");
    return last2;
  }

  function isIPv4(host) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
    var parts = host.split(".");
    for (var i = 0; i < parts.length; i++) {
      if (parseInt(parts[i], 10) > 255) return false;
    }
    return true;
  }

  function levenshtein(a, b) {
    a = String(a || ""); b = String(b || "");
    var m = a.length, n = b.length;
    if (!m) return n;
    if (!n) return m;
    var prev = [], cur = [], i, j;
    for (j = 0; j <= n; j++) prev[j] = j;
    for (i = 1; i <= m; i++) {
      cur[0] = i;
      for (j = 1; j <= n; j++) {
        var cost = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      }
      prev = cur.slice();
    }
    return prev[n];
  }

  /* ---------- URL 파싱·추출 ---------- */
  function parseUrlToken(rawToken) {
    var raw = String(rawToken || "").trim().replace(/[.,;:!?]+$/, "");
    if (!raw) return null;
    var scheme = "";
    var rest = raw;
    var sm = /^([a-z][a-z0-9+.-]*):\/\//i.exec(raw);
    if (sm) {
      scheme = sm[1].toLowerCase();
      rest = raw.slice(sm[0].length);
    }
    var cut = rest.search(/[\/?#]/);
    var authority = cut === -1 ? rest : rest.slice(0, cut);
    var tail = cut === -1 ? "" : rest.slice(cut);
    var atTrick = false;
    var userinfo = "";
    var hostPort = authority;
    var at = authority.lastIndexOf("@");
    if (at !== -1) {
      atTrick = true;
      userinfo = authority.slice(0, at);
      hostPort = authority.slice(at + 1);
    }
    var host = "", port = "", isV6 = false;
    if (hostPort.charAt(0) === "[") {
      var close = hostPort.indexOf("]");
      if (close !== -1) {
        host = hostPort.slice(0, close + 1);
        isV6 = true;
        if (hostPort.charAt(close + 1) === ":") port = hostPort.slice(close + 2);
      } else {
        host = hostPort;
      }
    } else {
      var colon = hostPort.lastIndexOf(":");
      if (colon !== -1 && /^\d{1,5}$/.test(hostPort.slice(colon + 1))) {
        host = hostPort.slice(0, colon);
        port = hostPort.slice(colon + 1);
      } else {
        host = hostPort;
      }
    }
    host = host.toLowerCase().replace(/\.$/, "");
    if (!host) return null;
    var v4 = !isV6 && isIPv4(host);
    var isIP = v4 || isV6 || /^\d{8,}$/.test(host);
    var tld = "";
    if (!isIP && host.indexOf(".") !== -1) tld = host.split(".").pop();
    var hostNoWww = host.replace(/^www\./, "");
    var base = isIP ? host : registrableDomain(hostNoWww);
    return {
      raw: raw,
      href: (scheme ? scheme + "://" : "") + rest,
      scheme: scheme,
      host: host,
      hostNoWww: hostNoWww,
      base: base,
      tld: tld,
      port: port,
      path: tail,
      atTrick: atTrick,
      userinfo: userinfo,
      isIP: isIP,
      isIPv4: v4,
      isIPv6: isV6,
      isPunycode: host.indexOf("xn--") !== -1
    };
  }

  function extractUrls(scanText) {
    var text = String(scanText || "");
    var out = [];
    var seen = {};
    var spans = [];

    function pushToken(token, start, end) {
      var u = parseUrlToken(token);
      if (!u) return;
      // URL에 스킴이 없고 TLD가 흔한 도메인 꼴이 아니면 제외
      if (!u.scheme && u.tld && !KNOWN_TLDS[u.tld] && u.tld.length !== 2) return;
      if (!u.scheme && !u.tld) return;
      var key = u.raw.toLowerCase();
      if (seen[key]) return;
      seen[key] = true;
      u.start = start;
      u.end = end;
      out.push(u);
      spans.push([start, end]);
    }

    function overlaps(start, end) {
      for (var i = 0; i < spans.length; i++) {
        if (start < spans[i][1] && end > spans[i][0]) return true;
      }
      return false;
    }

    var explicitRe = /https?:\/\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]+/gi;
    var m;
    while ((m = explicitRe.exec(text)) !== null) {
      var tok = m[0];
      var trim = 0;
      while (trim < tok.length && /[.,;:!?]$/.test(tok)) { tok = tok.slice(0, -1); trim++; }
      if (!tok) continue;
      pushToken(tok, m.index, m.index + tok.length);
    }

    var bareRe = /(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})(?::\d{2,5})?(?:\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]*)?/g;
    while ((m = bareRe.exec(text)) !== null) {
      var start = m.index, end = m.index + m[0].length;
      if (overlaps(start, end)) continue;
      var before = start > 0 ? text.charAt(start - 1) : "";
      if (before && /[A-Za-z0-9@._-]/.test(before)) continue;
      var after = end < text.length ? text.charAt(end) : "";
      if (after && /[A-Za-z0-9@_-]/.test(after)) continue;
      pushToken(m[0], start, end);
    }
    return out;
  }

  /* ---------- 도메인 공식 여부 ---------- */
  function isOfficialHostForGroup(host, group) {
    var h = String(host || "").toLowerCase();
    if (!h) return false;
    if (group.gov && (h === "go.kr" || h === "gov.kr" ||
        h.slice(-6) === ".go.kr" || h.slice(-7) === ".gov.kr")) return true;
    for (var i = 0; i < group.official.length; i++) {
      var off = group.official[i];
      if (h === off || h.slice(-(off.length + 1)) === "." + off) return true;
    }
    return false;
  }

  function isKnownLegitHost(host) {
    var h = String(host || "").toLowerCase().replace(/^www\./, "");
    var keys = Object.keys(KNOWN_LEGIT_DOMAINS);
    for (var i = 0; i < keys.length; i++) {
      if (h === keys[i] || h.slice(-(keys[i].length + 1)) === "." + keys[i]) return true;
    }
    return false;
  }

  function detectTyposquat(host) {
    var h = String(host || "").toLowerCase().replace(/^www\./, "");
    if (!h || isKnownLegitHost(h)) return null;
    var base = registrableDomain(h);
    var main = base.split(".")[0];
    var segments = h.split(/[.\-]/);
    var i, j, k;
    var officialDomains = Object.keys(KNOWN_LEGIT_DOMAINS);
    for (i = 0; i < officialDomains.length; i++) {
      var off = officialDomains[i];
      var offBase = registrableDomain(off);
      var offMain = offBase.split(".")[0];
      if (offMain.length >= 5 && main.length >= 4) {
        var dist = levenshtein(main, offMain);
        var maxDist = offMain.length >= 8 ? 2 : 1;
        if (dist > 0 && dist <= maxDist) {
          return { kind: "similar", token: offMain, official: off, detail: "철자 유사(" + host + " ↔ " + off + ")" };
        }
      }
      if (main === offMain && base !== offBase) {
        return { kind: "tld", token: offMain, official: off, detail: "같은 이름·다른 도메인(" + host + " ↔ " + off + ")" };
      }
    }
    for (j = 0; j < BRAND_TOKENS.length; j++) {
      var token = BRAND_TOKENS[j];
      for (k = 0; k < segments.length; k++) {
        var seg = segments[k];
        if (!seg) continue;
        if (token.length <= 3) {
          if (seg === token) return { kind: "brand", token: token, official: "", detail: "브랜드명 포함(" + host + ")" };
        } else if (seg.indexOf(token) !== -1) {
          return { kind: "brand", token: token, official: "", detail: "브랜드명 포함(" + host + ")" };
        }
      }
    }
    return null;
  }

  /* ---------- 하이라이트 범위 ---------- */
  function findHighlightRanges(text) {
    var s = String(text || "");
    var raw = [];
    var m, i;

    // 1) URL
    var urlSpans = [];
    var explicitRe = /https?:\/\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]+/gi;
    while ((m = explicitRe.exec(s)) !== null) {
      var tok = m[0];
      while (/[.,;:!?]$/.test(tok)) tok = tok.slice(0, -1);
      if (tok) {
        raw.push({ start: m.index, end: m.index + tok.length, type: "url", text: tok, priority: 1 });
        urlSpans.push([m.index, m.index + tok.length]);
      }
    }
    var bareRe = /(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})(?::\d{2,5})?(?:\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]*)?/g;
    while ((m = bareRe.exec(s)) !== null) {
      var st = m.index, en = m.index + m[0].length;
      var overlapUrl = false;
      for (i = 0; i < urlSpans.length; i++) {
        if (st < urlSpans[i][1] && en > urlSpans[i][0]) { overlapUrl = true; break; }
      }
      if (overlapUrl) continue;
      var before = st > 0 ? s.charAt(st - 1) : "";
      var after = en < s.length ? s.charAt(en) : "";
      if (before && /[A-Za-z0-9@._-]/.test(before)) continue;
      if (after && /[A-Za-z0-9@_-]/.test(after)) continue;
      var pu = parseUrlToken(m[0]);
      if (!pu || (!pu.scheme && pu.tld && !KNOWN_TLDS[pu.tld] && pu.tld.length !== 2)) continue;
      raw.push({ start: st, end: en, type: "url", text: m[0], priority: 1 });
      urlSpans.push([st, en]);
    }

    // 2) 전화번호
    var phoneSpans = [];
    var phoneRe = /(?:\+82[\s-]?)?0\d{1,2}[\s-]?\d{3,4}[\s-]?\d{4}|1[5-8]\d{2}[\s-]?\d{4}/g;
    while ((m = phoneRe.exec(s)) !== null) {
      var pst = m.index, pen = m.index + m[0].length;
      var pb = pst > 0 ? s.charAt(pst - 1) : "";
      var pa = pen < s.length ? s.charAt(pen) : "";
      if (pb && /[0-9-]/.test(pb)) continue;
      if (pa && /[0-9-]/.test(pa)) continue;
      raw.push({ start: pst, end: pen, type: "phone", text: m[0], priority: 2 });
      phoneSpans.push([pst, pen]);
    }

    // 3) 계좌번호 패턴
    var accountRe = /\d{2,6}[-\s]\d{2,6}[-\s]\d{2,8}/g;
    while ((m = accountRe.exec(s)) !== null) {
      var ast = m.index, aen = m.index + m[0].length;
      var ab = ast > 0 ? s.charAt(ast - 1) : "";
      var aa = aen < s.length ? s.charAt(aen) : "";
      if (ab && /[0-9-]/.test(ab)) continue;
      if (aa && /[0-9-]/.test(aa)) continue;
      var digits = m[0].replace(/\D/g, "").length;
      if (digits < 9 || digits > 16) continue;
      var overlap = false;
      for (i = 0; i < phoneSpans.length; i++) {
        if (ast < phoneSpans[i][1] && aen > phoneSpans[i][0]) { overlap = true; break; }
      }
      if (overlap) continue;
      raw.push({ start: ast, end: aen, type: "account", text: m[0], priority: 3 });
    }

    raw.sort(function (a, b) {
      if (a.start !== b.start) return a.start - b.start;
      return a.priority - b.priority;
    });
    var result = [];
    for (i = 0; i < raw.length; i++) {
      var cur = raw[i];
      if (result.length && cur.start < result[result.length - 1].end) continue;
      result.push(cur);
    }
    return result;
  }

  /* ---------- 점수·등급 ---------- */
  function levelFromScore(score) {
    if (score >= 60) {
      return { key: "high", emoji: "🔴", label: "높음", desc: "위험 신호가 많습니다. 링크를 누르지 말고 공식 창구로 직접 확인하세요." };
    }
    if (score >= 20) {
      return { key: "caution", emoji: "🟡", label: "주의", desc: "의심 신호가 있습니다. 링크를 누르기 전에 공식 앱·대표번호로 확인하세요." };
    }
    return { key: "low", emoji: "🟢", label: "낮음", desc: "현재 탐지된 위험 신호가 적지만, 안전을 보장하지는 않습니다." };
  }

  function severityFor(weight) {
    if (weight >= 15) return "high";
    if (weight >= 8) return "medium";
    return "low";
  }

  function severityLabel(sev) {
    if (sev === "high") return "높음";
    if (sev === "medium") return "주의";
    if (sev === "low") return "낮음";
    return "정보";
  }

  function uniq(arr) {
    var out = [], seen = {};
    for (var i = 0; i < arr.length; i++) {
      var k = String(arr[i]);
      if (!seen[k]) { seen[k] = 1; out.push(arr[i]); }
    }
    return out;
  }

  /* ---------- 핵심 분석 ---------- */
  function analyzeText(text) {
    var rawText = String(text == null ? "" : text);
    var scanText = normalizeDefang(rawText);
    var trimmed = rawText.replace(/^\s+|\s+$/g, "");
    if (!trimmed) {
      return {
        ok: false, input: rawText, score: 0, level: levelFromScore(0),
        signals: [], notes: [], urls: [], phones: [], accounts: [],
        highlights: [], summary: "", normalizedText: scanText
      };
    }

    var urls = extractUrls(scanText);
    var highlights = findHighlightRanges(rawText);
    var phones = uniq(highlights.filter(function (h) { return h.type === "phone"; }).map(function (h) { return h.text; }));
    var accounts = uniq(highlights.filter(function (h) { return h.type === "account"; }).map(function (h) { return h.text; }));

    // 키워드 대조는 URL 문자열을 뺀 본문에서 수행 (URL 안의 철자를 사칭 언급으로 오인하지 않게)
    var keywordText = scanText;
    urls.forEach(function (u) {
      if (u.raw) keywordText = keywordText.split(u.raw).join(" ");
    });
    var lowerKeywordText = keywordText.toLowerCase();

    var matchedGroups = [];
    OFFICIAL_GROUPS.forEach(function (g) {
      var matched = [];
      g.keywords.forEach(function (kw) {
        if (lowerKeywordText.indexOf(kw.toLowerCase()) !== -1) matched.push(kw);
      });
      if (matched.length) matchedGroups.push({ group: g, keywords: matched });
    });

    // URL별 플래그
    var allOfficialGroups = OFFICIAL_GROUPS;
    urls.forEach(function (u) {
      var flags = [];
      u.subdomainDepth = 0;
      if (!u.isIP) {
        var hp = u.hostNoWww.split(".");
        var bp = u.base.split(".");
        u.subdomainDepth = Math.max(0, hp.length - bp.length);
      }
      if (u.isPunycode) flags.push({ key: "punycode", label: "퓨니코드(xn--)", sev: "high" });
      if (u.isIP) flags.push({ key: "ip", label: "IP 주소", sev: "high" });
      if (u.port && u.port !== "80" && u.port !== "443") flags.push({ key: "port", label: "비표준 포트 " + u.port, sev: "medium" });
      if (u.subdomainDepth >= 3) flags.push({ key: "subdomain", label: "과도한 서브도메인", sev: "medium" });
      if (u.atTrick) flags.push({ key: "at", label: "@ 주소 위장", sev: "high" });
      if (SHORTENERS[u.base] || SHORTENERS[u.hostNoWww]) flags.push({ key: "short", label: "단축 URL", sev: "high" });
      if (u.tld && SUSPICIOUS_TLDS[u.tld]) flags.push({ key: "tld", label: "주의 TLD ." + u.tld, sev: "medium" });
      if (u.scheme === "http") flags.push({ key: "http", label: "HTTP(비암호화)", sev: "low" });
      u.flags = flags;
      var offNames = [];
      allOfficialGroups.forEach(function (g) {
        if (isOfficialHostForGroup(u.host, g)) offNames.push(g.name);
      });
      u.officialFor = uniq(offNames);
      u.isOfficial = u.officialFor.length > 0 || isKnownLegitHost(u.host);
      u.typosquat = detectTyposquat(u.host);
      if (u.typosquat) flags.push({ key: "typosquat", label: "유사 도메인 의심", sev: "high" });
      if (u.isOfficial) flags.push({ key: "official", label: "공식 도메인", sev: "low" });
    });

    var signals = [];
    var notes = [];
    function addSignal(id, weight, title, detail, evidence) {
      signals.push({
        id: id, weight: weight, severity: severityFor(weight),
        title: title, detail: detail, evidence: evidence || ""
      });
    }

    // ① URL 구조 신호
    var punyUrls = urls.filter(function (u) { return u.isPunycode; });
    if (punyUrls.length) {
      addSignal("url-punycode", 22, "퓨니코드(xn--) 도메인",
        "`xn--`로 시작하는 퓨니코드 도메인은 한글·영문 등 비슷하게 보이는 문자를 위장할 수 있습니다. 실제 표시 주소와 다른 곳으로 연결될 수 있습니다. 대상: " +
        punyUrls.map(function (u) { return u.host; }).join(", "));
    }
    var ipUrls = urls.filter(function (u) { return u.isIP; });
    if (ipUrls.length) {
      addSignal("url-ip", 25, "IP 주소를 직접 사용한 링크",
        "도메인 대신 IP 주소로 연결되는 링크는 정상 기관·은행 안내에 거의 쓰이지 않습니다. 대상: " +
        ipUrls.map(function (u) { return u.host; }).join(", "));
    }
    var portUrls = urls.filter(function (u) { return u.port && u.port !== "80" && u.port !== "443"; });
    if (portUrls.length) {
      addSignal("url-port", 12, "비표준 포트로 연결",
        "일반 웹(80/443)이 아닌 포트를 사용합니다. 대상: " +
        portUrls.map(function (u) { return u.host + ":" + u.port; }).join(", "));
    }
    var subUrls = urls.filter(function (u) { return u.subdomainDepth >= 3; });
    if (subUrls.length) {
      addSignal("url-subdomain", 8, "과도한 서브도메인",
        "도메인 앞에 하위 주소가 지나치게 많아 공식 도메인처럼 보이게 만든 구조일 수 있습니다. 대상: " +
        subUrls.map(function (u) { return u.host; }).join(", "));
    }
    var atUrls = urls.filter(function (u) { return u.atTrick; });
    if (atUrls.length) {
      addSignal("url-at", 20, "`@` 기호를 이용한 주소 위장",
        "`@` 앞부분은 로그인 정보로 처리되어 실제 접속지는 `@` 뒤의 도메인입니다. 실제 호스트: " +
        atUrls.map(function (u) { return u.host; }).join(", "));
    }
    var shortUrls = urls.filter(function (u) { return SHORTENERS[u.base] || SHORTENERS[u.hostNoWww]; });
    if (shortUrls.length) {
      addSignal("url-short", 24, "단축 URL",
        "단축 URL은 최종 목적지를 미리 볼 수 없어 피싱·악성 링크에 자주 쓰입니다. 대상: " +
        shortUrls.map(function (u) { return u.raw; }).join(", "));
    }
    var tldUrls = urls.filter(function (u) { return u.tld && SUSPICIOUS_TLDS[u.tld]; });
    if (tldUrls.length) {
      addSignal("url-tld", 10, "주의가 필요한 최상위 도메인",
        "무료·저가 등록이 쉬운 최상위 도메인은 사칭에 자주 쓰입니다. 대상: " +
        tldUrls.map(function (u) { return u.host; }).join(", "));
    }
    var httpUrls = urls.filter(function (u) { return u.scheme === "http"; });
    if (httpUrls.length) {
      addSignal("url-http", 6, "암호화되지 않은 HTTP 링크",
        "`https://`가 아닌 `http://` 링크는 전송 내용을 보호하지 않습니다. 대상: " +
        httpUrls.map(function (u) { return u.host; }).join(", "));
    }

    // ③ 사칭 키워드 vs 공식 도메인 불일치
    if (matchedGroups.length && urls.length) {
      var mismatchParts = [];
      var matchedOfficialNames = [];
      matchedGroups.forEach(function (mg) {
        var g = mg.group;
        var bad = urls.filter(function (u) { return !isOfficialHostForGroup(u.host, g); });
        var good = urls.filter(function (u) { return isOfficialHostForGroup(u.host, g); });
        if (bad.length) {
          var officialHint = g.official.length ? g.official.join(", ") : ".go.kr/.gov.kr";
          mismatchParts.push("'" + g.name + "' 언급(키워드: " + mg.keywords.join(", ") + ") → 실제 도메인 " +
            uniq(bad.map(function (u) { return u.host; })).join(", ") + " (공식: " + officialHint + ")");
        } else if (good.length) {
          matchedOfficialNames.push(g.name + " → " + uniq(good.map(function (u) { return u.host; })).join(", "));
        }
      });
      if (mismatchParts.length) {
        addSignal("keyword-mismatch", 20, "기관·은행 사칭 키워드와 도메인 불일치",
          "메시지에 기관·은행 이름이 있지만 링크 도메인이 공식 도메인과 다릅니다. " + mismatchParts.join(" / "));
      }
      if (matchedOfficialNames.length) {
        notes.push("언급된 기관·은행과 공식 도메인이 일치하는 링크가 있습니다: " + matchedOfficialNames.join(" / "));
      }
    } else if (matchedGroups.length && !urls.length) {
      notes.push("기관·은행 사칭 키워드(" + matchedGroups.map(function (mg) { return mg.group.name; }).join(", ") +
        ")가 있지만 URL이 없어 도메인 대조는 하지 않았습니다.");
    }

    // ④ 유사 도메인 (typosquatting)
    var typoUrls = urls.filter(function (u) { return !!u.typosquat; });
    if (typoUrls.length) {
      addSignal("typosquat", 18, "공식 도메인과 비슷한 유사 도메인",
        "브랜드 이름이 들어 있거나 철자가 비슷하지만 공식 도메인이 아닌 링크가 있습니다. " +
        uniq(typoUrls.map(function (u) { return u.typosquat.detail; })).join(", "));
    }

    // ④ 긴급 압박 문구
    var urgentHits = [];
    var urgentWeight = 0;
    URGENT_PATTERNS.forEach(function (p) {
      if (p.re.test(scanText)) {
        urgentHits.push(p.label);
        urgentWeight += p.weight;
      }
    });
    if (urgentHits.length) {
      urgentWeight = Math.min(35, urgentWeight);
      addSignal("urgent", urgentWeight, "긴급 압박·유도 문구",
        "판단을 서두르게 만드는 표현이 포함되어 있습니다: " + urgentHits.join(", ") +
        ". 실제 기관·은행은 문자·카톡 링크로 계좌 동결·출석 요구·미납 납부를 통보하지 않습니다.");
    }

    // ④ apk·원격 앱 설치
    var appHits = [];
    APP_INSTALL_PATTERNS.forEach(function (p) {
      if (p.re.test(scanText)) appHits.push(p.label);
    });
    if (appHits.length) {
      addSignal("app-install", 25, "앱 설치·원격 제어 유도",
        "`apk` 파일 설치나 원격지원 앱 설치를 요구하는 문구는 악성 앱 설치로 이어질 수 있습니다: " + appHits.join(", "));
    }

    // ⑤ 전화번호·계좌 패턴
    if (accounts.length) {
      addSignal("account", 10, "계좌번호·송금 유도 패턴",
        "계좌번호로 보이는 숫자 패턴이 포함되어 있습니다: " + accounts.join(", ") +
        ". 메시지에 적힌 계좌로 송금하지 말고 공식 앱·대표번호로 확인하세요.");
    }
    var premiumPhones = phones.filter(function (p) { return p.replace(/\D/g, "").indexOf("060") === 0; });
    if (premiumPhones.length) {
      addSignal("phone-premium", 8, "유료 정보·스팸 전화번호(060)",
        "060으로 시작하는 번호는 통화료가 높은 유료 서비스일 수 있습니다: " + premiumPhones.join(", "));
    }
    if (phones.length) {
      notes.push("전화번호 감지: " + phones.join(", ") +
        " — 메시지에 적힌 번호를 믿지 말고 공식 홈페이지·카드 뒷면·공식 앱의 공식 대표번호로 직접 확인하세요.");
    }
    if (accounts.length) {
      notes.push("계좌번호 패턴 감지: " + accounts.join(", ") +
        " — 송금 전 공식 앱·공식 대표번호로 계좌 명의를 직접 확인하세요.");
    }

    // 점수 합산 (100 상한)
    var score = 0;
    signals.forEach(function (s) { score += s.weight; });
    score = Math.max(0, Math.min(100, Math.round(score)));
    signals.sort(function (a, b) { return b.weight - a.weight; });

    var level = levelFromScore(score);
    var result = {
      ok: true,
      input: rawText,
      score: score,
      level: level,
      signals: signals,
      notes: uniq(notes),
      urls: urls,
      phones: phones,
      accounts: accounts,
      highlights: highlights,
      matchedGroups: matchedGroups.map(function (mg) { return { id: mg.group.id, name: mg.group.name, keywords: mg.keywords }; }),
      normalizedText: scanText,
      summary: ""
    };
    result.summary = buildSummary(result);
    return result;
  }

  function buildSummary(r) {
    if (!r || !r.ok) return "";
    var lines = [];
    lines.push("[모두닷 피싱 문자·링크 진단 결과]");
    lines.push("판정: " + r.level.emoji + " " + r.level.label + " (위험 점수 " + r.score + "/100)");
    lines.push("※ 정적 패턴 기반 참고 판정입니다. 법적·보안적 단정이 아닙니다.");
    lines.push("");
    lines.push("[탐지 사유] (" + r.signals.length + "건)");
    if (!r.signals.length) {
      lines.push("- 감지된 위험 신호가 없습니다. 그래도 모르는 링크는 누르지 마세요.");
    } else {
      r.signals.forEach(function (s, i) {
        lines.push((i + 1) + ". [" + severityLabel(s.severity) + "] " + s.title + " — " + s.detail);
      });
    }
    if (r.notes.length) {
      lines.push("");
      lines.push("[참고]");
      r.notes.forEach(function (n) { lines.push("- " + n); });
    }
    lines.push("");
    lines.push("[감지된 링크] (" + r.urls.length + "개)");
    if (!r.urls.length) {
      lines.push("- 없음");
    } else {
      r.urls.forEach(function (u) {
        var fl = u.flags && u.flags.length ? " / " + u.flags.map(function (f) { return f.label; }).join(", ") : "";
        lines.push("- " + u.raw + " (호스트: " + u.host + fl + ")");
      });
    }
    lines.push("");
    lines.push("[행동 가이드]");
    lines.push("- 링크를 누르지 마세요. 공식 앱·홈페이지 주소를 직접 입력해 확인하세요.");
    lines.push("- 전화·계좌는 메시지에 적힌 번호가 아니라 공식 대표번호로 직접 확인하세요.");
    lines.push("- 신고·상담: 경찰 112 · 사이버범죄 신고 118 · 금융감독원 1332");
    lines.push("- 이미 송금했다면 즉시 은행·카드사에 지급정지 및 보이스피싱 신고를 요청하세요.");
    lines.push("- apk·원격 앱을 설치했다면 연결을 끊고 118에 상담하세요.");
    return lines.join("\n");
  }

  /* ---------- 코어 노출 (테스트·재사용용) ---------- */
  root.PhishingCore = {
    analyzeText: analyzeText,
    extractUrls: extractUrls,
    parseUrlToken: parseUrlToken,
    detectTyposquat: detectTyposquat,
    registrableDomain: registrableDomain,
    findHighlightRanges: findHighlightRanges,
    levelFromScore: levelFromScore,
    buildSummary: buildSummary,
    escapeHtml: escapeHtml,
    OFFICIAL_GROUPS: OFFICIAL_GROUPS,
    SHORTENERS: SHORTENERS,
    SUSPICIOUS_TLDS: SUSPICIOUS_TLDS
  };
  if (typeof module !== "undefined" && module.exports) module.exports = root.PhishingCore;

  /* =========================================================
     UI (브라우저에서만 실행)
     ========================================================= */
  if (typeof document === "undefined") return;

  /* 샘플 문구: URL은 모두 문자열 조합으로만 표시하며 실제로 접속·요청하지 않는다. */
  var SAMPLE_SCHEME = "https:" + "//";
  var SAMPLE_PLAIN_SCHEME = "http:" + "//";
  var SAMPLES = {
    normal: "[모두택배] 고객님, 주문하신 상품이 오늘 출발 예정입니다.\n배송 조회: " + SAMPLE_SCHEME + "www.cjlogistics.com/ko/tool/parcel/tracking\n문의: 1588-1255 (고객센터)",
    fake: "[서울중앙지방검찰청] 귀하의 계좌가 범죄에 연루되어 계좌 동결 예정입니다.\n오늘까지 과태료 미납금 380,000원을 납부하지 않으면 출석 요구서가 발부됩니다.\n납부 계좌: 110-123-456789\n확인: " + SAMPLE_PLAIN_SCHEME + "seoul-prosecutor-check.top/pay?id=8821",
    bank: "[KB국민은행] 보안등급 상향이 필요합니다. 오늘 안에 본인확인을 완료하지 않으면 계좌 이용이 정지됩니다.\n" + SAMPLE_SCHEME + "kb-bank-secure.xyz/login\n" + SAMPLE_SCHEME + "xn--kb-3q2b.com/verify"
  };

  function byId(id) { return document.getElementById(id); }
  function setText(id, text) { var el = byId(id); if (el) el.textContent = text; }

  function highlightHtml(text, ranges) {
    var s = String(text || "");
    if (!ranges || !ranges.length) return escapeHtml(s);
    var out = "";
    var pos = 0;
    ranges.forEach(function (r) {
      if (r.start < pos) return;
      out += escapeHtml(s.slice(pos, r.start));
      var cls = r.type === "url" ? "ph-url" : (r.type === "phone" ? "ph-phone" : "ph-account");
      out += '<mark class="' + cls + '">' + escapeHtml(s.slice(r.start, r.end)) + "</mark>";
      pos = r.end;
    });
    out += escapeHtml(s.slice(pos));
    return out;
  }

  function badgeClass(sev) {
    if (sev === "high") return "high";
    if (sev === "medium") return "medium";
    if (sev === "low") return "local";
    return "normal";
  }

  function initPhishing() {
    var input = byId("phishing-input");
    var resultEl = byId("phishing-result");
    if (!input || !resultEl) return;

    function render() {
      var raw = input.value || "";
      if (!raw.replace(/\s+/g, "")) {
        resultEl.hidden = true;
        resultEl.setAttribute("data-score", "0");
        resultEl.setAttribute("data-level", "low");
        return;
      }
      var r = PhishingCore.analyzeText(raw);
      if (!r.ok) { resultEl.hidden = true; return; }
      resultEl.hidden = false;
      resultEl.setAttribute("data-score", String(r.score));
      resultEl.setAttribute("data-level", r.level.key);

      var verdict = byId("phishing-verdict");
      if (verdict) verdict.setAttribute("data-level", r.level.key);
      setText("phishing-score", String(r.score));
      setText("phishing-level", r.level.emoji + " " + r.level.label);
      setText("phishing-level-desc", r.level.desc);
      var meter = byId("phishing-meter");
      if (meter) meter.setAttribute("aria-valuenow", String(r.score));
      var fill = byId("phishing-meter-fill");
      if (fill) fill.style.width = r.score + "%";

      // 탐지 사유
      var reasonsEl = byId("phishing-reasons");
      if (reasonsEl) {
        if (!r.signals.length) {
          reasonsEl.innerHTML = '<li class="phishing-ok">감지된 위험 신호가 없습니다. 그래도 모르는 링크는 누르지 말고 공식 앱·홈페이지에서 직접 확인하세요.</li>';
        } else {
          reasonsEl.innerHTML = r.signals.map(function (s) {
            return '<li class="is-' + s.severity + '"><span class="badge ' + badgeClass(s.severity) + '">' +
              escapeHtml(severityLabel(s.severity)) + '</span> <span class="ph-title">' + escapeHtml(s.title) +
              '</span> <span class="ph-detail">' + escapeHtml(s.detail) + "</span></li>";
          }).join("");
        }
      }
      var notesEl = byId("phishing-notes");
      if (notesEl) {
        notesEl.innerHTML = r.notes.length ? "참고: " + r.notes.map(escapeHtml).join(" · ") : "";
        notesEl.hidden = !r.notes.length;
      }

      // 감지된 링크
      var urlsEl = byId("phishing-urls");
      if (urlsEl) {
        if (!r.urls.length) {
          urlsEl.innerHTML = '<li class="phishing-small">URL이 감지되지 않았습니다.</li>';
        } else {
          urlsEl.innerHTML = r.urls.map(function (u) {
            var flags = (u.flags || []).map(function (f) {
              return '<span class="badge ' + badgeClass(f.sev) + '">' + escapeHtml(f.label) + "</span>";
            }).join("");
            return "<li><div>" + escapeHtml(u.raw) + "</div>" +
              '<div class="phishing-small">호스트: ' + escapeHtml(u.host) +
              (u.port ? " · 포트: " + escapeHtml(u.port) : "") + "</div>" +
              (flags ? '<div class="phishing-url-flags">' + flags + "</div>" : "") + "</li>";
          }).join("");
        }
      }
      var urlsBlock = byId("phishing-urls-block");
      if (urlsBlock) urlsBlock.hidden = false;

      // 입력 문구 하이라이트
      var hlEl = byId("phishing-highlight");
      if (hlEl) hlEl.innerHTML = highlightHtml(raw, r.highlights);
      var legendEl = byId("phishing-legend");
      if (legendEl) {
        var urlCount = r.urls.length;
        var phoneCount = r.phones.length;
        var acctCount = r.accounts.length;
        legendEl.innerHTML = "링크 " + urlCount + "개 · 전화번호 " + phoneCount + "개 · 계좌 패턴 " + acctCount + "개 감지";
      }

      // 전화번호·계좌 안내
      var contactBlock = byId("phishing-contact-block");
      var contactNote = byId("phishing-contact-note");
      if (contactBlock && contactNote) {
        var parts = [];
        if (r.phones.length) {
          parts.push("전화번호: " + r.phones.join(", ") +
            " — 메시지에 적힌 번호를 믿지 말고 공식 홈페이지·카드 뒷면·공식 앱의 공식 대표번호로 직접 확인하세요.");
        }
        if (r.accounts.length) {
          parts.push("계좌 패턴: " + r.accounts.join(", ") +
            " — 송금 전 공식 앱·공식 대표번호로 계좌 명의를 직접 확인하세요.");
        }
        contactNote.textContent = parts.join(" / ");
        contactBlock.hidden = !parts.length;
      }

      // 요약 복사
      setText("phishing-summary-text", r.summary);
    }

    input.addEventListener("input", render);
    var analyzeBtn = byId("phishing-analyze");
    if (analyzeBtn) analyzeBtn.addEventListener("click", render);
    var clearBtn = byId("phishing-clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        input.value = "";
        render();
        try { input.focus(); } catch (e) {}
      });
    }
    var sampleMap = {
      "phishing-sample-normal": "normal",
      "phishing-sample-fake": "fake",
      "phishing-sample-bank": "bank"
    };
    Object.keys(sampleMap).forEach(function (id) {
      var btn = byId(id);
      if (!btn) return;
      btn.addEventListener("click", function () {
        input.value = SAMPLES[sampleMap[id]];
        render();
        try { input.focus(); } catch (e) {}
      });
    });
    render();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initPhishing);
  } else {
    initPhishing();
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
