/* =========================================================
   네트워크·보안 도구 — 코어 단위 테스트
   실행 1) Node.js:  node tests/core-tests.js   (Node가 있는 환경)
   실행 2) QuickJS:  python3 tests/run-tests.py  (Node 없이 검증)
   ========================================================= */
(function (root) {
  "use strict";

  var SAMPLE_LOG = [
    "2026-12-23 02:14:07 gateway sshd[4122]: Failed password for admin from 45.83.12.201 port 51422 ssh2",
    "2026-12-23 02:14:09 gateway sshd[4122]: Failed password for admin from 45.83.12.201 port 51423 ssh2",
    "2026-12-23 02:15:31 firewall: ALLOW tcp 185.220.101.7:443 -> 10.10.5.21:3389",
    "2026-12-23 02:16:02 web: GET hxxps://cdn-update[.]click/payload/stage2.ps1 Host: cdn-update[.]click",
    "2026-12-23 02:16:05 web: referer=hxxp://malware-drop[.]xyz/gate.php?cid=7 ua=\"Mozilla/5.0\"",
    "2026-12-23 02:17:44 av: quarantine C:\\Users\\Public\\svchost.exe sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "2026-12-23 02:17:44 av: sample md5=5d41402abc4b2a76b9719d911017c592 (ledger 5d41402abc4b2a76b9719d911017c592)",
    "2026-12-23 02:18:10 dns: query suspicious-domain.top A 104.21.44.9 (internal 172.16.4.18)",
    "2026-12-23 02:20:11 audit: empty-file sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709"
  ].join("\n");

  var SAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJob25nLmdpbGRvbmciLCJuYW1lIjoi7ZmN6ri464-ZIiwicm9sZSI6InNlY3VyaXR5LWFuYWx5c3QiLCJpYXQiOjE3NjY0MjI4MDAsImV4cCI6MTg5MzQ1NjAwMH0.c2lnbmF0dXJlLWV4YW1wbGU";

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
    function near(actual, expected, tol, label) {
      var t = tol == null ? 0.01 : tol;
      if (Math.abs(actual - expected) > t) throw new Error((label || "") + " 기대 " + expected + " ± " + t + ", 실제 " + actual);
    }
    function has(arr, v, label) {
      if (arr.indexOf(v) === -1) throw new Error((label || "") + " 배열에 " + JSON.stringify(v) + " 없음: " + JSON.stringify(arr));
    }
    function throws(fn, label) {
      var threw = false;
      try { fn(); } catch (e) { threw = true; }
      if (!threw) throw new Error((label || "") + " 예외가 발생해야 합니다");
    }
    function lcg(seed) {
      var s = seed >>> 0;
      return function (max) {
        s = (s * 1664525 + 1013904223) >>> 0;
        return Math.floor((s / 4294967296) * max);
      };
    }

    /* ================= CIDR / 서브넷 ================= */
    check("CIDR: 192.168.10.25/24 기본 계산", function () {
      var r = Core.cidrInfo("192.168.10.25/24");
      ok(r.ok, "ok여야 함");
      eq(r.network, "192.168.10.0", "네트워크");
      eq(r.broadcast, "192.168.10.255", "브로드캐스트");
      eq(r.firstHost, "192.168.10.1", "첫 호스트");
      eq(r.lastHost, "192.168.10.254", "마지막 호스트");
      eq(r.rangeText, "192.168.10.1 – 192.168.10.254", "호스트 범위");
      eq(r.mask, "255.255.255.0", "마스크");
      eq(r.wildcard, "0.0.0.255", "와일드카드");
      eq(r.notation, "192.168.10.0/24", "CIDR 표기");
      eq(r.total, 256, "총 IP");
      eq(r.usable, 254, "가용 IP");
      eq(r.hostBits, 8, "호스트 비트");
      eq(r.ipClass.letter, "C", "클래스");
      eq(r.kind.key, "private", "주소 구분");
      eq(r.kind.isPublic, false, "공인 여부");
      eq(r.ipBits, "11000000101010000000101000011001", "32비트 이진수");
      eq(r.maskBits, "11111111111111111111111100000000", "마스크 이진수");
      ok(r.kind.label.indexOf("사설") !== -1, "사설 라벨");
    });

    check("CIDR: 10.0.0.1/8", function () {
      var r = Core.cidrInfo("10.0.0.1/8");
      eq(r.network, "10.0.0.0");
      eq(r.broadcast, "10.255.255.255");
      eq(r.mask, "255.0.0.0");
      eq(r.wildcard, "0.255.255.255");
      eq(r.total, 16777216);
      eq(r.usable, 16777214);
      eq(r.ipClass.letter, "A");
      eq(r.kind.key, "private");
    });

    check("CIDR: 172.16.5.4/12 (사설 경계)", function () {
      var r = Core.cidrInfo("172.16.5.4/12");
      eq(r.network, "172.16.0.0");
      eq(r.broadcast, "172.31.255.255");
      eq(r.mask, "255.240.0.0");
      eq(r.total, 1048576);
      eq(r.usable, 1048574);
      eq(r.kind.key, "private");
    });

    check("CIDR: 172.32.5.4/12는 공인", function () {
      var r = Core.cidrInfo("172.32.5.4/12");
      eq(r.network, "172.32.0.0");
      eq(r.broadcast, "172.47.255.255");
      eq(r.kind.key, "public");
      eq(r.kind.isPublic, true);
    });

    check("CIDR: 203.0.113.7/30 (문서용 대역 · 호스트 2개)", function () {
      var r = Core.cidrInfo("203.0.113.7/30");
      eq(r.network, "203.0.113.4");
      eq(r.broadcast, "203.0.113.7");
      eq(r.rangeText, "203.0.113.5 – 203.0.113.6");
      eq(r.total, 4);
      eq(r.usable, 2);
      eq(r.kind.key, "doc");
    });

    check("CIDR: 8.8.8.8/32 (단일 호스트)", function () {
      var r = Core.cidrInfo("8.8.8.8/32");
      eq(r.network, "8.8.8.8");
      eq(r.broadcast, "8.8.8.8");
      eq(r.rangeText, "8.8.8.8");
      eq(r.total, 1);
      eq(r.usable, 1);
      eq(r.mask, "255.255.255.255");
      eq(r.wildcard, "0.0.0.0");
      eq(r.ipClass.letter, "A");
      eq(r.kind.key, "public");
    });

    check("CIDR: 10.0.0.0/31 (RFC 3021 점대점)", function () {
      var r = Core.cidrInfo("10.0.0.0/31");
      eq(r.network, "10.0.0.0");
      eq(r.broadcast, "10.0.0.1");
      eq(r.rangeText, "10.0.0.0 – 10.0.0.1");
      eq(r.total, 2);
      eq(r.usable, 2);
    });

    check("CIDR: 0.0.0.0/0 전체 대역", function () {
      var r = Core.cidrInfo("0.0.0.0/0");
      eq(r.network, "0.0.0.0");
      eq(r.broadcast, "255.255.255.255");
      eq(r.mask, "0.0.0.0");
      eq(r.wildcard, "255.255.255.255");
      eq(r.total, 4294967296);
      eq(r.usable, 4294967294);
      eq(r.firstHost, "0.0.0.1");
      eq(r.lastHost, "255.255.255.254");
      eq(r.kind.key, "reserved");
    });

    check("CIDR: 프리픽스 생략 시 /32", function () {
      var r = Core.cidrInfo("192.168.1.1");
      ok(r.ok);
      eq(r.prefix, 32);
      eq(r.usable, 1);
    });

    check("CIDR: 공백 포함 입력", function () {
      var r = Core.cidrInfo("  10.20.30.40/28  ");
      ok(r.ok);
      eq(r.network, "10.20.30.32");
      eq(r.broadcast, "10.20.30.47");
      eq(r.usable, 14);
    });

    check("CIDR: 잘못된 입력은 한국어 오류 메시지", function () {
      var bad = ["", "abc", "256.1.1.1/24", "192.168.1/24", "192.168.1.1/33", "192.168.1.1/-1", "192.168.1.1/24/8", "192.168.001.1/24", "1.2.3.4/abc", "192.168.1.1/00", "192.168.1.1/08"];
      for (var i = 0; i < bad.length; i++) {
        var r = Core.cidrInfo(bad[i]);
        ok(!r.ok, "실패해야 함: " + bad[i]);
        ok(typeof r.error === "string" && r.error.length > 5, "오류 메시지: " + bad[i]);
      }
    });

    check("IP 분류: 사설/루프백/링크로컬/CGNAT/멀티캐스트/예약/공인", function () {
      eq(Core.classifyIp(Core.parseIPv4("10.1.2.3")).key, "private");
      eq(Core.classifyIp(Core.parseIPv4("192.168.1.1")).key, "private");
      eq(Core.classifyIp(Core.parseIPv4("172.15.255.255")).key, "public");
      eq(Core.classifyIp(Core.parseIPv4("172.31.255.255")).key, "private");
      eq(Core.classifyIp(Core.parseIPv4("127.0.0.1")).key, "loopback");
      eq(Core.classifyIp(Core.parseIPv4("169.254.1.2")).key, "linklocal");
      eq(Core.classifyIp(Core.parseIPv4("100.64.1.1")).key, "cgnat");
      eq(Core.classifyIp(Core.parseIPv4("100.128.1.1")).key, "public");
      eq(Core.classifyIp(Core.parseIPv4("224.0.0.1")).key, "multicast");
      eq(Core.classifyIp(Core.parseIPv4("240.1.1.1")).key, "reserved");
      eq(Core.classifyIp(Core.parseIPv4("255.255.255.255")).key, "broadcast");
      eq(Core.classifyIp(Core.parseIPv4("192.0.2.1")).key, "doc");
      eq(Core.classifyIp(Core.parseIPv4("198.51.100.5")).key, "doc");
      eq(Core.classifyIp(Core.parseIPv4("198.18.1.1")).key, "benchmark");
      eq(Core.classifyIp(Core.parseIPv4("8.8.8.8")).key, "public");
      eq(Core.classifyIp(Core.parseIPv4("0.0.0.0")).key, "reserved");
    });

    check("uint32ToIp / formatInt", function () {
      eq(Core.uint32ToIp(0), "0.0.0.0");
      eq(Core.uint32ToIp(4294967295), "255.255.255.255");
      eq(Core.uint32ToIp(Core.parseIPv4("1.2.3.4")), "1.2.3.4");
      eq(Core.formatInt(4294967296), "4,294,967,296");
      eq(Core.formatInt(254), "254");
    });

    /* ================= 포트 ================= */
    check("포트: 45개 이상(60개) 내장", function () {
      ok(Core.PORTS.length >= 45, "개수: " + Core.PORTS.length);
      eq(Core.PORTS.length, 60);
    });

    check("포트: 필수 포트 포함", function () {
      var required = ["22", "23", "25", "53", "80", "88", "110", "123", "137-139", "143", "161", "162", "389", "443", "445",
        "636", "1433", "1521", "3306", "3389", "5432", "5900", "6379", "5985", "5986", "9200", "27017", "6443", "2375", "2376"];
      var map = {};
      Core.PORTS.forEach(function (p) { map[p.p] = p; });
      for (var i = 0; i < required.length; i++) ok(map[required[i]], "필수 포트 누락: " + required[i]);
      eq(map["137-139"].e, 139, "NetBIOS 범위 끝");
    });

    check("포트: 모든 항목의 용도·위험·정책이 100자 이내", function () {
      Core.PORTS.forEach(function (p) {
        ok(p.purpose && p.purpose.length <= 100, p.p + " purpose 길이 " + (p.purpose || "").length);
        ok(p.danger && p.danger.length <= 100, p.p + " danger 길이 " + (p.danger || "").length);
        ok(p.policy && p.policy.length <= 100, p.p + " policy 길이 " + (p.policy || "").length);
        ok(/^(TCP|UDP|TCP\/UDP)$/.test(p.proto), p.p + " proto: " + p.proto);
        ok(p.risk === "high" || p.risk === "medium" || p.risk === "normal", p.p + " risk: " + p.risk);
        ok(p.s <= p.e, p.p + " 범위");
      });
    });

    check("포트: 포트 번호 검색(3389 → RDP)", function () {
      var r = Core.searchPorts("3389", "all");
      ok(r.length >= 1, "결과 없음");
      eq(r[0].svc, "RDP");
    });

    check("포트: 범위 포트 검색(137, 139 → NetBIOS)", function () {
      var a = Core.searchPorts("137", "all");
      var b = Core.searchPorts("139", "all");
      ok(a.some(function (p) { return p.p === "137-139"; }), "137 → NetBIOS");
      ok(b.some(function (p) { return p.p === "137-139"; }), "139 → NetBIOS");
    });

    check("포트: 서비스명 검색(대소문자 무시 · redis)", function () {
      var r = Core.searchPorts("REDIS", "all");
      ok(r.some(function (p) { return p.p === "6379"; }), "Redis 6379");
    });

    check("포트: 키워드 검색(원격)", function () {
      var r = Core.searchPorts("원격", "all");
      ok(r.length >= 5, "원격 결과 " + r.length);
      ok(r.some(function (p) { return p.p === "3389"; }), "RDP 포함");
      ok(r.some(function (p) { return p.p === "22"; }), "SSH 포함");
    });

    check("포트: 위험도 필터(high)", function () {
      var r = Core.searchPorts("", "high");
      ok(r.length > 10, "고위험 개수 " + r.length);
      r.forEach(function (p) { eq(p.risk, "high"); });
      var all = Core.searchPorts("", "all");
      var h = all.filter(function (p) { return p.risk === "high"; }).length;
      var m = all.filter(function (p) { return p.risk === "medium"; }).length;
      var n = all.filter(function (p) { return p.risk === "normal"; }).length;
      eq(h + m + n, all.length, "위험도 합계");
      eq(Core.searchPorts("", "normal").length, n, "일반 필터");
    });

    check("포트: 검색 + 위험도 필터 조합, 결과 없음", function () {
      eq(Core.searchPorts("zzznomatch", "all").length, 0);
      eq(Core.searchPorts("3389", "normal").length, 0);
      ok(Core.searchPorts("windows 445", "all").some(function (p) { return p.p === "445"; }), "다중 키워드 AND");
    });

    function portNums(query) {
      return Core.searchPorts(query, "all").map(function (p) { return p.p; });
    }

    check("포트: 정규화(공백·특수문자 무시) · 초성 추출", function () {
      eq(Core.normalizePortText("원격 접속!"), "원격접속");
      eq(Core.normalizePortText(" File-Sharing "), "filesharing");
      eq(Core.portChosung("원격"), "ㅇㄱ");
      eq(Core.portChosung("데이터베이스"), "ㄷㅇㅌㅂㅇㅅ");
      var a = portNums("데이터 베이스");
      var b = portNums("데이터베이스");
      eq(a.join(","), b.join(","), "띄어쓰기 무시");
      eq(portNums("파일 공유").join(","), portNums("파일공유").join(","), "파일 공유 = 파일공유");
    });

    check("포트: 유사어 — 디비/DB/캐시 → 데이터베이스 포트", function () {
      var want = ["1433", "1521", "3306", "5432", "6379", "9200", "9300", "11211", "27017"];
      ["디비", "데이터베이스", "db", "sql", "캐시"].forEach(function (q) {
        var nums = portNums(q);
        want.forEach(function (n) {
          ok(nums.indexOf(n) !== -1, q + " → " + n + " 누락: " + JSON.stringify(nums));
        });
      });
      eq(portNums("디비").join(","), want.join(","), "디비 결과 집합");
    });

    check("포트: 유사어 — 원격/터미널/콘솔 → SSH·RDP·Telnet·VNC", function () {
      ["원격", "원격접속", "원격데스크탑", "터미널", "콘솔"].forEach(function (q) {
        var nums = portNums(q);
        ["22", "23", "3389", "5900", "5985", "5986"].forEach(function (n) {
          ok(nums.indexOf(n) !== -1, q + " → " + n + " 누락: " + JSON.stringify(nums));
        });
      });
    });

    check("포트: 유사어 — 메일/이메일/우편/송신 → SMTP·IMAP·POP3", function () {
      var want = ["25", "110", "143", "465", "587", "993", "995"];
      ["메일", "이메일", "우편", "송신"].forEach(function (q) {
        var nums = portNums(q);
        want.forEach(function (n) {
          ok(nums.indexOf(n) !== -1, q + " → " + n + " 누락: " + JSON.stringify(nums));
        });
      });
      eq(portNums("이메일").join(","), want.join(","), "이메일 결과 집합");
    });

    check("포트: 유사어 — 파일/파일공유/윈도우공유/업로드 → FTP·SMB·NFS", function () {
      ["파일", "파일공유", "윈도우공유", "업로드"].forEach(function (q) {
        var nums = portNums(q);
        ["20", "21", "22", "69", "445", "2049", "873", "137-139"].forEach(function (n) {
          ok(nums.indexOf(n) !== -1, q + " → " + n + " 누락: " + JSON.stringify(nums));
        });
      });
    });

    check("포트: 유사어 — 웹/홈페이지/인증서/tls → HTTP(S) 포트", function () {
      ["웹", "홈페이지", "사이트", "인증서", "tls", "ssl"].forEach(function (q) {
        var nums = portNums(q);
        ["80", "443", "8080", "8443"].forEach(function (n) {
          ok(nums.indexOf(n) !== -1, q + " → " + n + " 누락: " + JSON.stringify(nums));
        });
      });
      eq(portNums("홈페이지").join(","), "80,443,8080,8443", "홈페이지 결과 집합");
    });

    check("포트: 유사어 — 인프라(도메인·아이피·시간·로그·모니터링·관리)", function () {
      ok(portNums("네임서버").indexOf("53") !== -1, "네임서버 → DNS 53");
      ok(portNums("도메인").indexOf("53") !== -1, "도메인 → DNS 53");
      eq(portNums("아이피").join(","), "67,68", "아이피 → DHCP");
      ok(portNums("시간").indexOf("123") !== -1, "시간 → NTP 123");
      ok(portNums("로그").indexOf("514") !== -1, "로그 → Syslog 514");
      var mon = portNums("모니터링");
      ["161", "162", "514", "5601", "9090"].forEach(function (n) {
        ok(mon.indexOf(n) !== -1, "모니터링 → " + n + " 누락: " + JSON.stringify(mon));
      });
      var mgmt = portNums("관리");
      ["88", "389", "636", "161", "162"].forEach(function (n) {
        ok(mgmt.indexOf(n) !== -1, "관리 → " + n + " 누락: " + JSON.stringify(mgmt));
      });
    });

    check("포트: 유사어 — VPN·터널·프록시·컨테이너·쿠버네티스", function () {
      var vpn = portNums("vpn");
      ok(vpn.indexOf("1194") !== -1 && vpn.indexOf("1723") !== -1, "vpn → OpenVPN·PPTP");
      var tun = portNums("터널");
      ok(tun.indexOf("1194") !== -1 && tun.indexOf("1723") !== -1, "터널 → VPN 포트");
      var prox = portNums("프록시");
      ok(prox.indexOf("1080") !== -1 && prox.indexOf("3128") !== -1, "프록시 → SOCKS·Squid");
      var cont = portNums("컨테이너");
      ok(cont.indexOf("2375") !== -1 && cont.indexOf("6443") !== -1, "컨테이너 → Docker·Kubernetes");
      eq(portNums("쿠버네티스").join(","), "2375,2376,6443", "쿠버네티스 결과 집합");
    });

    check("포트: 초성 검색 (ㅇㄱ→원격, ㅁㅇ→메일, ㅍㅇ→파일)", function () {
      var a = portNums("ㅇㄱ");
      ok(a.indexOf("22") !== -1 && a.indexOf("3389") !== -1 && a.indexOf("5900") !== -1, "ㅇㄱ → 원격: " + JSON.stringify(a));
      var m = portNums("ㅁㅇ");
      ok(m.indexOf("25") !== -1 && m.indexOf("993") !== -1, "ㅁㅇ → 메일: " + JSON.stringify(m));
      var f = portNums("ㅍㅇ");
      ok(f.indexOf("21") !== -1 && f.indexOf("445") !== -1 && f.indexOf("2049") !== -1, "ㅍㅇ → 파일: " + JSON.stringify(f));
      ok(portNums("ㅇㄱㅈㅅ").indexOf("3389") !== -1, "ㅇㄱㅈㅅ → 원격접속");
      ok(portNums("ㄷㅇㅌㅂㅇㅅ").indexOf("27017") !== -1, "ㄷㅇㅌㅂㅇㅅ → 데이터베이스");
      eq(portNums("ㅁㅇ").join(","), "25,110,143,465,587,993,995", "ㅁㅇ 결과 집합");
    });

    check("포트: 숫자만 입력하면 포트 번호/범위만 정확히 일치", function () {
      eq(portNums("3389").join(","), "3389", "3389");
      eq(portNums("23").join(","), "23", "23은 2375·123과 섞이지 않음");
      eq(portNums("445").join(","), "445", "445");
      eq(portNums("137").join(","), "137-139", "137 → 범위 137-139");
      eq(portNums("137-139").join(","), "137-139", "137-139 표기 직접 검색");
      eq(portNums("138").join(","), "137-139", "범위 안 번호 138");
      eq(portNums("443").join(","), "443", "443은 8443과 섞이지 않음");
    });

    check("포트: 유사어 안내 문구와 특수문자 입력 안전성", function () {
      var h = Core.portSearchHint("디비").join(" ");
      ok(h.indexOf("데이터베이스") !== -1, "디비 안내: " + h);
      ok(Core.portSearchHint("ㅇㄱ").join(" ").indexOf("초성") !== -1, "초성 안내");
      eq(Core.portSearchHint("").length, 0, "빈 검색어 안내 없음");
      eq(Core.portSearchHint("zzznomatch").length, 0, "일치 없음 안내 없음");
      eq(portNums("<img src=x onerror=alert(1)>").length, 0, "HTML 입력은 결과 0");
      eq(portNums("!!!").length, 0, "특수문자만 입력은 결과 0");
      ok(Core.portSearchHint("<img src=x onerror=alert(1)>").join(" ").indexOf("유사어") === -1, "특수문자 입력은 유사어 안내 없음");
    });

    check("포트: 추천 검색어 — 완성형 1글자 (원·디·파·메)", function () {
      var won = Core.portSearchSuggestions("원", 8);
      ok(won.indexOf("원격") !== -1 && won.indexOf("원격접속") !== -1, "원 → " + JSON.stringify(won));
      ok(won.length <= 8, "원 최대 8개: " + won.length);
      var di = Core.portSearchSuggestions("디", 8);
      ok(di[0] === "디비" && di.indexOf("디렉터리") !== -1, "디 → " + JSON.stringify(di));
      var pa = Core.portSearchSuggestions("파", 8);
      ok(pa.indexOf("파일") !== -1 && pa.indexOf("파일공유") !== -1, "파 → " + JSON.stringify(pa));
      var me = Core.portSearchSuggestions("메", 8);
      ok(me.indexOf("메일") !== -1 && me.indexOf("메일서버") !== -1, "메 → " + JSON.stringify(me));
      var web = Core.portSearchSuggestions("웹", 8);
      ok(web.indexOf("웹") === -1 && web.indexOf("웹서버") !== -1, "웹(완전 일치는 제외) → " + JSON.stringify(web));
    });

    check("포트: 추천 검색어 — 초성 1글자 (ㄷ·ㅇ·ㅍ·ㅁ)", function () {
      var d = Core.portSearchSuggestions("ㄷ", 8);
      ["디비", "데이터베이스", "도메인", "도커"].forEach(function (t) {
        ok(d.indexOf(t) !== -1, "ㄷ → " + t + " 누락: " + JSON.stringify(d));
      });
      ok(d.length <= 8, "ㄷ 최대 8개: " + d.length);
      var ieung = Core.portSearchSuggestions("ㅇ", 8);
      ok(ieung.indexOf("원격") !== -1 && ieung.indexOf("아이피") !== -1 && ieung.indexOf("인증") !== -1, "ㅇ → " + JSON.stringify(ieung));
      var ph = Core.portSearchSuggestions("ㅍ", 8);
      ok(ph.indexOf("파일") !== -1 && ph.indexOf("프록시") !== -1, "ㅍ → " + JSON.stringify(ph));
      var m = Core.portSearchSuggestions("ㅁ", 8);
      ok(m.indexOf("메일") !== -1 && m.indexOf("모니터링") !== -1, "ㅁ → " + JSON.stringify(m));
    });

    check("포트: 추천 검색어 — 영문·숫자 1글자 (s·r·3)", function () {
      var s = Core.portSearchSuggestions("s", 8);
      ok(s.indexOf("ssh") !== -1 && s.indexOf("smtp") !== -1 && s.indexOf("smb") !== -1, "s → " + JSON.stringify(s));
      ok(s.length <= 8, "s 최대 8개");
      var r = Core.portSearchSuggestions("r", 8);
      ok(r.indexOf("rdp") !== -1 && r.indexOf("redis") !== -1, "r → " + JSON.stringify(r));
      var three = Core.portSearchSuggestions("3", 8);
      ok(three.indexOf("3389") !== -1 && three.indexOf("3306") !== -1 && three.indexOf("443") === -1, "3 → " + JSON.stringify(three));
      var four = Core.portSearchSuggestions("44", 8);
      ok(four.indexOf("443") !== -1 && four.indexOf("445") !== -1 && four.indexOf("4444") !== -1, "44 → " + JSON.stringify(four));
    });

    check("포트: 추천 검색어 — 숨김 조건·최대 개수·추천어는 모두 검색 결과가 있음", function () {
      eq(Core.portSearchSuggestions("", 8).length, 0, "빈 입력은 추천 없음");
      eq(Core.portSearchSuggestions("   ", 8).length, 0, "공백만 입력은 추천 없음");
      eq(Core.portSearchSuggestions("ssh", 8).length, 0, "완전 일치 키워드만 남으면 숨김(ssh)");
      eq(Core.portSearchSuggestions("zzznomatch", 8).length, 0, "일치 없음 숨김");
      eq(Core.portSearchSuggestions("!!!", 8).length, 0, "특수문자만 숨김");
      eq(Core.portSearchSuggestions("ㅇ").length, 8, "기본 최대 8개");
      ok(Core.portSearchSuggestions("ㅇ", 100).length >= 8, "후보 충분");
      ["원", "ㄷ", "s", "3", "ㅇ", "파", "메", "ㅁ", "ㅍ", "r"].forEach(function (q) {
        Core.portSearchSuggestions(q).forEach(function (t) {
          ok(Core.searchPorts(t, "all").length > 0, q + " 추천어 결과 없음: " + t);
        });
      });
    });

    check("포트: 추천 검색어 — 접두사·초성 일치 검증과 특수문자 안전성", function () {
      Core.portSearchSuggestions("ㄷ", 8).forEach(function (t) {
        ok(Core.portChosung(t).indexOf("ㄷ") === 0, "ㄷ 후보 초성 불일치: " + t);
      });
      Core.portSearchSuggestions("원", 8).forEach(function (t) {
        ok(t.indexOf("원") === 0, "원 후보 접두사 불일치: " + t);
      });
      Core.portSearchSuggestions("3", 8).forEach(function (t) {
        ok(t.indexOf("3") === 0, "3 후보 접두사 불일치: " + t);
      });
      Core.portSearchSuggestions("ㅈ", 8).forEach(function (t) {
        ok(/^[\uAC00-\uD7A3]/.test(t), "초성 후보는 한글 시작: " + t);
      });
      eq(Core.portSearchSuggestions("<img src=x onerror=alert(1)>", 8).length, 0, "HTML 입력은 추천 없음");
      eq(Core.portSearchSuggestions("\"><script>window.__x=1</script>", 8).length, 0, "스크립트 입력은 추천 없음");
    });

    /* ================= IOC 추출 ================= */
    check("IOC: 샘플 로그에서 IP·도메인·URL·해시 추출", function () {
      var r = Core.extractIOCs(SAMPLE_LOG, { excludePrivate: false, defang: true });
      eq(r.ips.length, 5, "IP 개수");
      eq(r.counts.ipPublic, 3, "공인 IP");
      eq(r.counts.ipPrivate, 2, "사설 IP");
      var ipv = r.ips.map(function (x) { return x.value; });
      has(ipv, "45.83.12.201");
      has(ipv, "185.220.101.7");
      has(ipv, "10.10.5.21");
      has(ipv, "104.21.44.9");
      has(ipv, "172.16.4.18");
      eq(r.domains.length, 3, "도메인 개수");
      has(r.domains, "cdn-update.click");
      has(r.domains, "malware-drop.xyz");
      has(r.domains, "suspicious-domain.top");
      eq(r.urls.length, 2, "URL 개수");
      has(r.urls, "https://cdn-update.click/payload/stage2.ps1");
      has(r.urls, "http://malware-drop.xyz/gate.php?cid=7");
      eq(r.hashes.length, 3, "해시 개수(중복 제거)");
      var hv = r.hashes.map(function (x) { return x.type + ":" + x.value; });
      has(hv, "SHA-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
      has(hv, "MD5:5d41402abc4b2a76b9719d911017c592");
      has(hv, "SHA-1:da39a3ee5e6b4b0d3255bfef95601890afd80709");
      var rdp = r.ips.filter(function (x) { return x.value === "10.10.5.21"; })[0];
      eq(rdp.kind.key, "private", "사설 분류");
      var pub = r.ips.filter(function (x) { return x.value === "45.83.12.201"; })[0];
      eq(pub.isPublic, true, "공인 분류");
    });

    check("IOC: 공인 IP만 표시 옵션", function () {
      var r = Core.extractIOCs(SAMPLE_LOG, { excludePrivate: true, defang: true });
      eq(r.ips.length, 3, "공인만");
      r.ips.forEach(function (ip) { eq(ip.isPublic, true); });
      eq(r.counts.ipExcluded, 2, "제외 개수");
      eq(r.counts.domain, 3, "도메인 유지");
    });

    check("IOC: 디펜그 복원 끄기", function () {
      var r = Core.extractIOCs("GET hxxps://cdn-update[.]click/payload/stage2.ps1 Host: cdn-update[.]click", { defang: false });
      eq(r.urls.length, 0, "URL 없음");
      eq(r.domains.length, 0, "도메인 없음");
      var r2 = Core.extractIOCs("GET hxxps://cdn-update[.]click/payload/stage2.ps1", { defang: true });
      eq(r2.urls.length, 1);
      eq(r2.domains.length, 1);
    });

    check("IOC: 잘못된 IPv4·경계 문자 제외", function () {
      var r = Core.extractIOCs("999.1.1.1 256.0.0.1 010.1.1.1 1.2.3.4.5 x1.2.3.4", { defang: false });
      eq(r.ips.length, 0, "IP: " + JSON.stringify(r.ips.map(function (x) { return x.value; })));
      var r2 = Core.extractIOCs("src=8.8.8.8:53 dst=[1.1.1.1]", { defang: false });
      eq(r2.ips.length, 2);
    });

    check("IOC: 해시 경계 검사 및 소문자 정규화", function () {
      var up = "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08";
      var r = Core.extractIOCs("x" + up + " " + up, { defang: false });
      eq(r.hashes.length, 1, "앞에 x가 붙은 해시는 제외하고 중복 제거");
      eq(r.hashes[0].value, up.toLowerCase());
      eq(r.hashes[0].type, "SHA-256");
      var r2 = Core.extractIOCs("abcd1234", { defang: false });
      eq(r2.hashes.length, 0, "짧은 문자열은 해시 아님");
    });

    check("IOC: URL 끝 문장부호 정리와 중복 제거", function () {
      var r = Core.extractIOCs("see (https://evil-example.com/a.html), and https://evil-example.com/a.html.", { defang: false });
      eq(r.urls.length, 1, "URL 중복 제거: " + JSON.stringify(r.urls));
      eq(r.urls[0], "https://evil-example.com/a.html");
      eq(r.domains.length, 1, "도메인 중복 제거");
    });

    check("IOC: 빈 입력", function () {
      var r = Core.extractIOCs("", {});
      eq(r.counts.ip + r.counts.domain + r.counts.url + r.counts.hash, 0);
    });

    check("IOC: 밑줄(_)로 이어진 호스트 이름 일부를 도메인으로 오인하지 않음", function () {
      var r = Core.extractIOCs("bad_domain.com evil.com a_domain.com _dmarc.example.com ok-domain.co.kr", { defang: false });
      eq(r.domains.join(","), "evil.com,ok-domain.co.kr", "도메인: " + JSON.stringify(r.domains));
    });

    /* ================= 인코딩 ================= */
    check("UTF-8: 한글·이모지 인코딩/디코딩", function () {
      eq(Core.utf8Encode("가").join(","), "234,176,128");
      eq(Core.utf8Decode([234, 176, 128]), "가");
      var bytes = Core.utf8Encode("보안 🔒");
      eq(Core.utf8Decode(bytes), "보안 🔒");
    });

    check("Base64: 한글 UTF-8 안전 인코딩/디코딩", function () {
      eq(Core.base64Encode("안녕하세요"), "7JWI64WV7ZWY7IS47JqU");
      eq(Core.base64Decode("7JWI64WV7ZWY7IS47JqU"), "안녕하세요");
      eq(Core.base64Encode("hello world"), "aGVsbG8gd29ybGQ=");
      eq(Core.base64Decode("aGVsbG8gd29ybGQ="), "hello world");
      eq(Core.base64Encode("🔒"), "8J+Ukg==", "이모지(4바이트)");
      eq(Core.base64Decode("8J+Ukg"), "🔒", "패딩 없는 이모지");
      var text = "보안 로그 테스트 🛡 Base64 왕복";
      eq(Core.base64Decode(Core.base64Encode(text)), text, "왕복");
    });

    check("Base64: URL-safe 문자와 패딩 없는 입력", function () {
      eq(Core.base64Decode("eyJhIjoxfQ"), '{"a":1}');
      eq(Core.base64Decode("eyJhIjoxfQ=="), '{"a":1}');
      eq(Core.base64Decode("PDw_Pz8-Pg"), "<<???>>");
      eq(Core.base64Decode(""), "");
    });

    check("Base64: 잘못된 입력은 예외", function () {
      throws(function () { Core.base64Decode("!!!notbase64!!!"); });
      throws(function () { Core.base64Decode("abcde"); });
      throws(function () { Core.base64Decode("ab=c"); });
    });

    check("Base64: 패딩과 잘못된 문자를 구분해 YQ!!·YWJ!을 오류로 처리", function () {
      throws(function () { Core.base64Decode("YQ!!"); });
      throws(function () { Core.base64Decode("YWJ!"); });
      throws(function () { Core.base64Decode("YQ==YQ=="); });
      eq(Core.base64Decode("YQ=="), "a", "정상 패딩은 그대로 디코드");
    });

    check("URL 인코딩/디코딩", function () {
      eq(Core.urlEncode("검색어=보안 로그&page=1"), "%EA%B2%80%EC%83%89%EC%96%B4%3D%EB%B3%B4%EC%95%88%20%EB%A1%9C%EA%B7%B8%26page%3D1");
      eq(Core.urlDecode("%EA%B2%80%EC%83%89%EC%96%B4%3D%EB%B3%B4%EC%95%88%20%EB%A1%9C%EA%B7%B8%26page%3D1"), "검색어=보안 로그&page=1");
      eq(Core.urlEncode("100%"), "100%25");
      eq(Core.urlDecode("100%25"), "100%");
      eq(Core.urlDecode("a+b"), "a b", "+ 를 공백으로 해석");
      throws(function () { Core.urlDecode("100%"); });
      throws(function () { Core.urlDecode("%E0%A4%A"); });
    });

    /* ================= JWT ================= */
    check("JWT: 헤더·페이로드 디코드와 KST 만료 시각", function () {
      var r = Core.decodeJwt(SAMPLE_JWT, { nowSec: 1766424000 });
      ok(r.ok, r.error);
      eq(r.header.alg, "HS256");
      eq(r.header.typ, "JWT");
      eq(r.payload.sub, "hong.gildong");
      eq(r.payload.name, "홍길동");
      eq(r.payload.exp, 1893456000);
      eq(r.verified, false);
      eq(r.claims.length, 2, "iat·exp");
      var exp = r.claims.filter(function (c) { return c.name === "exp"; })[0];
      eq(exp.kst, "2030-01-01 09:00:00 (KST)");
      eq(exp.statusClass, "ok");
      ok(exp.status.indexOf("유효") !== -1, "유효 상태");
      ok(r.payloadJson.indexOf('"sub": "hong.gildong"') !== -1, "보기 좋은 JSON");
    });

    check("JWT: 만료된 토큰 판별", function () {
      var r = Core.decodeJwt(SAMPLE_JWT, { nowSec: 1900000000 });
      ok(r.ok);
      var exp = r.claims.filter(function (c) { return c.name === "exp"; })[0];
      eq(exp.statusClass, "expired");
      ok(r.warnings.some(function (w) { return w.text.indexOf("만료") !== -1; }), "만료 경고");
    });

    check("JWT: Bearer 접두사 제거", function () {
      var r = Core.decodeJwt("Bearer " + SAMPLE_JWT, { nowSec: 1766424000 });
      ok(r.ok);
      eq(r.payload.sub, "hong.gildong");
    });

    check("JWT: alg=none 경고", function () {
      var header = Core.base64Encode('{"alg":"none","typ":"JWT"}').replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
      var payload = Core.base64Encode('{"sub":"x"}').replace(/=+$/, "");
      var r = Core.decodeJwt(header + "." + payload + ".", { nowSec: 1766424000 });
      ok(r.ok, r.error);
      ok(r.warnings.some(function (w) { return w.text.indexOf("alg=none") !== -1; }), "alg none 경고");
      ok(r.warnings.some(function (w) { return w.text.indexOf("exp") !== -1; }), "exp 없음 안내");
    });

    check("JWT: 잘못된 토큰 오류 처리", function () {
      ok(!Core.decodeJwt("", {}).ok);
      ok(!Core.decodeJwt("abc", {}).ok);
      ok(!Core.decodeJwt("a.b.c", {}).ok);
      ok(!Core.decodeJwt("eyJhbGciOiJIUzI1NiJ9.aGVsbG8.sig", {}).ok, "JSON 아닌 페이로드");
      var jwe = Core.decodeJwt("a.b.c.d.e", {});
      ok(!jwe.ok);
      ok(jwe.error.indexOf("JWE") !== -1, "JWE 안내");
      var arr = Core.decodeJwt(Core.base64Encode("[1,2]") + "." + Core.base64Encode("{}") + ".x", {});
      ok(!arr.ok, "배열 헤더 거부");
    });

    check("JWT: KST 시각 변환과 기간 표기", function () {
      eq(Core.formatKst(0), "1970-01-01 09:00:00 (KST)");
      eq(Core.formatKst(1893456000), "2030-01-01 09:00:00 (KST)");
      eq(Core.formatDuration(3661), "1시간 1분");
      eq(Core.formatDuration(90000), "1일 1시간");
      eq(Core.formatDuration(0), "0초");
    });

    /* ================= 비밀번호 ================= */
    check("비밀번호: 생성 옵션·문자 집합·길이", function () {
      var r = Core.generatePassword({ length: 20, rng: lcg(42) });
      ok(!r.error, r.error);
      eq(r.password.length, 20);
      ok(/[a-z]/.test(r.password), "소문자 포함");
      ok(/[A-Z]/.test(r.password), "대문자 포함");
      ok(/[0-9]/.test(r.password), "숫자 포함");
      ok(/[^a-zA-Z0-9]/.test(r.password), "특수문자 포함");
      eq(r.poolSize, 87);
      near(r.entropy, 20 * Math.log(87) / Math.LN2, 0.001);
      eq(r.level, 5);
      eq(r.label, "매우 강함");
      ok(typeof r.crackTime === "string" && r.crackTime.length > 0);
    });

    check("비밀번호: 모호 문자 제외(0Oo1lI|)", function () {
      var r = Core.generatePassword({ length: 40, excludeAmbiguous: true, rng: lcg(7) });
      eq(r.poolSize, 81, "소문자 24 + 대문자 24 + 숫자 8 + 특수 25");
      for (var i = 0; i < r.password.length; i++) {
        ok(Core.PW_AMBIGUOUS.indexOf(r.password.charAt(i)) === -1, "모호 문자 " + r.password.charAt(i));
      }
      eq(Core.PW_SETS.symbols.length, 25);
    });

    check("비밀번호: 문자 집합 일부 선택·길이 보정", function () {
      var d = Core.generatePassword({ length: 8, lower: false, upper: false, digits: true, symbols: false, rng: lcg(1) });
      ok(/^[0-9]{8}$/.test(d.password), "숫자만: " + d.password);
      eq(d.poolSize, 10);
      eq(d.level, 1, "숫자 8자 약함");
      var small = Core.generatePassword({ length: 3, rng: lcg(1) });
      eq(small.password.length, 8, "최소 8자");
      var big = Core.generatePassword({ length: 200, rng: lcg(1) });
      eq(big.password.length, 64, "최대 64자");
    });

    check("비밀번호: 문자 종류 미선택 오류", function () {
      var r = Core.generatePassword({ length: 16, lower: false, upper: false, digits: false, symbols: false });
      ok(r.error && r.error.indexOf("최소") !== -1);
    });

    check("비밀번호: 결정론적 난수로 매 생성마다 다른 값", function () {
      var a = Core.generatePassword({ length: 16, rng: lcg(1) });
      var b = Core.generatePassword({ length: 16, rng: lcg(2) });
      ok(a.password !== b.password, "다른 난수 → 다른 결과");
    });

    check("비밀번호 강도: 흔한 패턴 감지", function () {
      var r = Core.analyzePassword("password");
      eq(r.level, 1, "매우 약함");
      ok(r.warnings.some(function (w) { return w.text.indexOf("흔한") !== -1; }), "흔한 패턴 경고");
      ok(r.warnings.some(function (w) { return w.text.indexOf("12자") !== -1; }), "길이 경고");
      var r2 = Core.analyzePassword("Admin1234!");
      eq(r2.level, 1, "흔한 패턴은 1단계로 제한");
    });

    check("비밀번호 강도: 연속·반복·연도 패턴 감점", function () {
      var seq = Core.analyzePassword("Abcdefgh1234!@");
      ok(seq.warnings.some(function (w) { return w.text.indexOf("연속") !== -1; }), "연속 패턴");
      ok(seq.level <= 3, "감점");
      var rep = Core.analyzePassword("aaaa");
      eq(rep.level, 1);
      ok(rep.warnings.some(function (w) { return w.text.indexOf("반복") !== -1; }), "반복 경고");
      var year = Core.analyzePassword("Secure1990!x");
      ok(year.warnings.some(function (w) { return w.text.indexOf("연도") !== -1; }), "연도 경고");
    });

    check("비밀번호 강도: 강한 비밀번호", function () {
      var r = Core.analyzePassword("Tr0ub4dor&3xK!");
      eq(r.length, 14);
      eq(r.hasLower, true);
      eq(r.hasUpper, true);
      eq(r.hasDigit, true);
      eq(r.hasSymbol, true);
      eq(r.poolSize, 87);
      near(r.entropy, 14 * Math.log(87) / Math.LN2, 0.001);
      eq(r.level, 5);
      eq(r.warnings.length, 0, "경고 없음: " + JSON.stringify(r.warnings));
      eq(Core.analyzePassword(""), null);
    });

    check("포트: 서비스명·태그 직접 일치가 정책·설명 본문 매칭보다 위에 정렬", function () {
      var ssh = Core.searchPorts("ssh", "all");
      ok(ssh.length >= 1 && ssh[0].p === "22" && ssh[0].svc === "SSH", "ssh 첫 결과 SSH 22: " + ssh[0].p);
      var won = Core.searchPorts("원격 접속", "all");
      var rabbit = won.map(function (x) { return x.p; }).indexOf("5672");
      ok(rabbit === -1 || rabbit === won.length - 1, "방화벽 정책 본문만 매칭된 5672 RabbitMQ는 맨 끝: " + rabbit + "/" + won.length);
      ok(won[0].p === "22" || won[0].p === "23" || won[0].p === "3389" || won[0].p === "5900", "원격 접속 최상단은 직접 일치 서비스: " + won[0].p);
    });

    check("비밀번호 강도: 엔트로피 등급 경계", function () {
      eq(Core.gradeFromEntropy(27).level, 1);
      eq(Core.gradeFromEntropy(28).level, 2);
      eq(Core.gradeFromEntropy(35.9).level, 2);
      eq(Core.gradeFromEntropy(36).level, 3);
      eq(Core.gradeFromEntropy(59.9).level, 3);
      eq(Core.gradeFromEntropy(60).level, 4);
      eq(Core.gradeFromEntropy(79.9).level, 4);
      eq(Core.gradeFromEntropy(80).level, 5);
      eq(Core.formatCrackTime(0.4), "1초 미만");
      eq(Core.formatCrackTime(90), "2분");
      eq(Core.formatCrackTime(3600 * 5), "5시간");
    });

    return results;
  }

  root.__runSecToolkitTests = run;

  // Node.js에서 직접 실행하는 경우
  if (typeof module !== "undefined" && module.exports && typeof require === "function") {
    if (require.main === module) {
      var Core = require("../app.js");
      var res = run(Core);
      console.log("통과 " + res.passed + "건 / 전체 " + res.total + "건 (실패 " + res.failed + "건)");
      res.failures.forEach(function (f) { console.log("  ✗ " + f); });
      process.exit(res.failed ? 1 : 0);
    }
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
