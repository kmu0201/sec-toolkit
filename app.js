/* =========================================================
   네트워크·보안 도구 (sec-toolkit) — app.js
   바닐라 JS · 외부 CDN/서버 통신 없음 · 100% 클라이언트 사이드
   1) CIDR/서브넷 계산  2) 포트·방화벽 조회  3) IOC 추출
   4) 인코딩·JWT·해시   5) 비밀번호 생성·강도 체크
   ========================================================= */
(function (root) {
  "use strict";

  /* =========================================================
     공통 유틸
     ========================================================= */
  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  function formatInt(n) {
    var s = String(Math.round(Number(n) || 0));
    var neg = s.charAt(0) === "-";
    if (neg) s = s.slice(1);
    s = s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return (neg ? "-" : "") + s;
  }
  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /* =========================================================
     1. IPv4 / CIDR 코어
     ========================================================= */
  function parseIPv4(str) {
    if (typeof str !== "string") return null;
    var s = str.trim();
    var parts = s.split(".");
    if (parts.length !== 4) return null;
    var out = 0;
    for (var i = 0; i < 4; i++) {
      var p = parts[i];
      if (!/^\d{1,3}$/.test(p)) return null;
      if (p.length > 1 && p.charAt(0) === "0") return null;
      var n = parseInt(p, 10);
      if (n < 0 || n > 255) return null;
      out = out * 256 + n;
    }
    return out >>> 0;
  }

  function uint32ToIp(n) {
    n = n >>> 0;
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  }

  function classifyIp(n) {
    n = n >>> 0;
    var a = (n >>> 24) & 255;
    var b = (n >>> 16) & 255;
    var c = (n >>> 8) & 255;
    if (n === 4294967295) {
      return { key: "broadcast", badge: "local", short: "브로드캐스트", label: "제한 브로드캐스트 (255.255.255.255)", sub: "로컬 링크 전체 대상 · 라우팅 불가", isPublic: false };
    }
    if (a === 127) {
      return { key: "loopback", badge: "loopback", short: "루프백", label: "루프백 (127.0.0.0/8)", sub: "로컬 호스트 자신을 가리키는 주소", isPublic: false };
    }
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return { key: "private", badge: "private", short: "사설", label: "사설 IP (RFC 1918)", sub: "인터넷 라우팅 불가 · 내부망 전용", isPublic: false };
    }
    if (a === 169 && b === 254) {
      return { key: "linklocal", badge: "private", short: "링크로컬", label: "링크로컬 / APIPA (169.254.0.0/16)", sub: "DHCP 실패 시 자동 설정 · 로컬 링크 전용", isPublic: false };
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { key: "cgnat", badge: "private", short: "CGNAT", label: "공유 주소 CGNAT (100.64.0.0/10)", sub: "통신사 공유 주소 · 인터넷 직접 라우팅 불가", isPublic: false };
    }
    if (a === 0) {
      return { key: "reserved", badge: "local", short: "예약", label: "예약 / '이 네트워크' (0.0.0.0/8)", sub: "미지정·초기화에 쓰이는 예약 대역", isPublic: false };
    }
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
      return { key: "doc", badge: "private", short: "문서용", label: "문서·예제용 (RFC 5737)", sub: "설명·교육용 예약 대역 · 실제 인터넷에 라우팅되지 않음", isPublic: false };
    }
    if (a === 198 && (b === 18 || b === 19)) {
      return { key: "benchmark", badge: "private", short: "벤치마크", label: "벤치마크용 (198.18.0.0/15)", sub: "네트워크 측정용 예약 대역", isPublic: false };
    }
    if (a >= 224 && a <= 239) {
      return { key: "multicast", badge: "local", short: "멀티캐스트", label: "멀티캐스트 (224.0.0.0/4)", sub: "그룹 통신용 주소 (예: 224.0.0.1 전체 호스트)", isPublic: false };
    }
    if (a >= 240) {
      return { key: "reserved", badge: "local", short: "예약", label: "예약 대역 (240.0.0.0/4)", sub: "실험·향후 사용을 위해 예약된 주소", isPublic: false };
    }
    return { key: "public", badge: "public", short: "공인", label: "공인 IP (Public)", sub: "인터넷에서 라우팅 가능한 주소", isPublic: true };
  }

  function ipClass(n) {
    var a = (n >>> 24) & 255;
    if (a < 128) return { letter: "A", range: "0.0.0.0 – 127.255.255.255", desc: "대규모 네트워크 (기본 마스크 /8)" };
    if (a < 192) return { letter: "B", range: "128.0.0.0 – 191.255.255.255", desc: "중규모 네트워크 (기본 마스크 /16)" };
    if (a < 224) return { letter: "C", range: "192.0.0.0 – 223.255.255.255", desc: "소규모 네트워크 (기본 마스크 /24)" };
    if (a < 240) return { letter: "D", range: "224.0.0.0 – 239.255.255.255", desc: "멀티캐스트 전용" };
    return { letter: "E", range: "240.0.0.0 – 255.255.255.255", desc: "예약·실험 전용" };
  }

  function parseCidr(input) {
    var s = String(input == null ? "" : input).trim();
    if (!s) return { error: "IP 주소 또는 CIDR을 입력하세요. 예: 192.168.10.0/24" };
    var slash = s.indexOf("/");
    var ipPart = s;
    var prefixPart = null;
    if (slash !== -1) {
      if (s.indexOf("/", slash + 1) !== -1) return { error: "CIDR 표기에는 '/'를 한 번만 쓸 수 있습니다." };
      ipPart = s.slice(0, slash).trim();
      prefixPart = s.slice(slash + 1).trim();
    }
    var ipInt = parseIPv4(ipPart);
    if (ipInt === null) {
      return { error: "'" + (ipPart || s) + "' 은(는) 올바른 IPv4 주소가 아닙니다. 점으로 구분된 0~255 숫자 4개를 입력하세요." };
    }
    var prefix = 32;
    if (prefixPart !== null) {
      /* 앞자리 0("/00", "/08")은 거부하고 한 자리 0 또는 1~32 범위의 두 자리만 허용 */
      if (!/^(?:0|[1-9]\d?)$/.test(prefixPart)) return { error: "프리픽스는 0~32 사이의 숫자여야 합니다. 예: /24" };
      prefix = parseInt(prefixPart, 10);
      if (prefix < 0 || prefix > 32) return { error: "프리픽스는 0~32 사이여야 합니다. (입력값: /" + prefixPart + ")" };
    }
    return { ipInt: ipInt, ipText: uint32ToIp(ipInt), prefix: prefix };
  }

  function cidrInfo(input) {
    var p = parseCidr(input);
    if (p.error) return { ok: false, error: p.error };
    var prefix = p.prefix;
    var mask = prefix === 0 ? 0 : ((4294967295 << (32 - prefix)) >>> 0);
    var wildcard = (~mask) >>> 0;
    var network = (p.ipInt & mask) >>> 0;
    var broadcast = (network | wildcard) >>> 0;
    var total = Math.pow(2, 32 - prefix);
    var usable, firstHost, lastHost, usableNote, note;
    if (prefix === 32) {
      usable = 1; firstHost = network; lastHost = network;
      usableNote = "/32 단일 호스트 주소";
      note = "/32는 단일 호스트 경로로, 주소 1개(입력한 IP)만 사용합니다.";
    } else if (prefix === 31) {
      usable = 2; firstHost = network; lastHost = broadcast;
      usableNote = "RFC 3021 점대점 링크 · 주소 2개 모두 호스트로 사용";
      note = "/31(RFC 3021 점대점 링크)은 주소 2개를 모두 링크 양 끝 호스트로 사용합니다.";
    } else if (prefix === 0) {
      usable = total - 2; firstHost = (network + 1) >>> 0; lastHost = (broadcast - 1) >>> 0;
      usableNote = "네트워크·브로드캐스트 주소 제외";
      note = "프리픽스 /0은 전체 IPv4 주소 공간(4,294,967,296개)을 뜻합니다.";
    } else {
      usable = total - 2; firstHost = (network + 1) >>> 0; lastHost = (broadcast - 1) >>> 0;
      usableNote = "네트워크·브로드캐스트 주소 제외";
      note = "호스트 비트 " + (32 - prefix) + "개로 총 " + formatInt(total) + "개 주소를 표현하며, 네트워크·브로드캐스트 주소 2개를 제외한 " + formatInt(usable) + "개를 호스트에 할당할 수 있습니다.";
    }
    var kind = classifyIp(p.ipInt);
    var cls = ipClass(p.ipInt);
    var rangeText = firstHost === lastHost ? uint32ToIp(firstHost) : uint32ToIp(firstHost) + " – " + uint32ToIp(lastHost);
    // 32비트 이진 문자열
    var ipBits = "";
    var maskBits = "";
    for (var i = 31; i >= 0; i--) {
      ipBits += String((p.ipInt >>> i) & 1);
      maskBits += String((mask >>> i) & 1);
    }
    return {
      ok: true,
      ipInt: p.ipInt,
      ipText: p.ipText,
      prefix: prefix,
      networkInt: network,
      network: uint32ToIp(network),
      broadcast: uint32ToIp(broadcast),
      firstHost: uint32ToIp(firstHost),
      lastHost: uint32ToIp(lastHost),
      rangeText: rangeText,
      mask: uint32ToIp(mask),
      wildcard: uint32ToIp(wildcard),
      maskInt: mask,
      notation: uint32ToIp(network) + "/" + prefix,
      hostBits: 32 - prefix,
      total: total,
      usable: usable,
      usableNote: usableNote,
      ipClass: cls,
      kind: kind,
      ipBits: ipBits,
      maskBits: maskBits,
      note: note
    };
  }

  /* =========================================================
     2. 포트 번호 & 방화벽 정책 데이터 (60종)
     각 항목의 purpose(용도) · danger(위험) · policy(정책)는 100자 이내
     ========================================================= */
  var RISK_LABEL = { high: "고위험", medium: "주의", normal: "일반" };

  var PORTS = [
    { p: "20", s: 20, e: 20, svc: "FTP-DATA", ko: "FTP 데이터 전송", proto: "TCP", risk: "high", tags: "파일공유 ftp",
      purpose: "FTP 액티브 모드 파일 전송용 데이터 채널",
      danger: "제어 채널과 함께 평문으로 파일 내용이 오가 유출·변조에 노출됨",
      policy: "외부 차단. 내부 파일 전송은 SFTP(22)·HTTPS로 대체하고 서버 간 필요 IP만 허용" },
    { p: "21", s: 21, e: 21, svc: "FTP", ko: "FTP 제어 채널", proto: "TCP", risk: "high", tags: "파일공유 ftp",
      purpose: "FTP 제어 채널 (로그인·명령 전달)",
      danger: "계정·명령이 평문 전송되고 익명 로그인·무차별 대입 공격 표적이 됨",
      policy: "기본 차단. 불가피하면 SFTP로 전환하고 업무 IP만 허용 후 익명 로그인 비활성화" },
    { p: "22", s: 22, e: 22, svc: "SSH", ko: "SSH 원격 셸·파일 전송", proto: "TCP", risk: "high", tags: "원격접속 관리 ssh sftp",
      purpose: "암호화된 원격 셸·파일 전송(SCP/SFTP)·터널링",
      danger: "외부 노출 시 무차별 대입·탈취 키 공격과 내부망 횡적 이동 발판이 됨",
      policy: "관리망·점프호스트 IP만 허용. 키 인증·2차 인증 필수, 루트·비밀번호 로그인 차단" },
    { p: "23", s: 23, e: 23, svc: "Telnet", ko: "Telnet 평문 원격 접속", proto: "TCP", risk: "high", tags: "원격접속 레거시 telnet",
      purpose: "평문 원격 터미널 (레거시 장비·네트워크 장비 관리)",
      danger: "계정과 세션 내용이 평문 전송되어 스니핑 즉시 장비 탈취로 이어짐",
      policy: "전 구간 차단. 레거시 장비는 SSH·HTTPS 관리로 전환 후 관리 VLAN에서만 예외 허용" },
    { p: "25", s: 25, e: 25, svc: "SMTP", ko: "SMTP 메일 릴레이", proto: "TCP", risk: "medium", tags: "메일 smtp",
      purpose: "메일 서버 간 메일 전송(SMTP 릴레이)",
      danger: "오픈 릴레이 설정 시 스팸 경유지가 되고, 평문 사용 시 메일 내용이 노출됨",
      policy: "메일 서버에서만 인터넷·제휴 도메인으로 허용. 오픈 릴레이 차단과 SPF·DKIM 적용" },
    { p: "53", s: 53, e: 53, svc: "DNS", ko: "DNS 이름 조회·영역 전송", proto: "TCP/UDP", risk: "medium", tags: "dns 이름조회",
      purpose: "도메인 이름 조회(UDP)와 영역 전송(TCP)",
      danger: "DNS 터널링 유출·증폭 DDoS·캐시 포이즈닝, 영역 전송 시 내부 자산 노출",
      policy: "내부 DNS로만 UDP 53 허용, 외부 직접 조회 차단. TCP 53은 서버 간 영역 전송만 허용" },
    { p: "67", s: 67, e: 67, svc: "DHCP", ko: "DHCP 서버", proto: "UDP", risk: "normal", tags: "dhcp 주소할당",
      purpose: "DHCP 서버가 클라이언트에 IP·게이트웨이·DNS를 할당",
      danger: "위조 DHCP로 트래픽 가로채기, 예비 서버 무단 가동 시 주소 충돌·장애",
      policy: "지정 DHCP 서버에서 클라이언트 VLAN으로만 허용. DHCP 스누핑으로 위조 서버 차단" },
    { p: "68", s: 68, e: 68, svc: "DHCP Client", ko: "DHCP 클라이언트", proto: "UDP", risk: "normal", tags: "dhcp 주소할당",
      purpose: "DHCP 클라이언트가 주소 할당·갱신 응답을 받는 포트",
      danger: "클라이언트 위조 요청으로 주소 풀 고갈, 위조 서버 응답 수용 위험",
      policy: "내부 클라이언트 VLAN에서 DHCP 서버 방향으로만 허용. 인터넷 방향 차단" },
    { p: "69", s: 69, e: 69, svc: "TFTP", ko: "TFTP 단순 파일 전송", proto: "UDP", risk: "high", tags: "파일공유 장비백업 tftp",
      purpose: "단순 파일 전송 (네트워크 장비 펌웨어·설정 백업)",
      danger: "인증·암호화가 없어 누구나 설정·펌웨어를 읽고 덮어쓸 수 있음",
      policy: "전 구간 차단. 이미지 배포 시 관리 서버와 대상 장비 간 일시적으로만 허용" },
    { p: "80", s: 80, e: 80, svc: "HTTP", ko: "HTTP 웹 서비스", proto: "TCP", risk: "medium", tags: "웹 http",
      purpose: "웹 서비스 비암호화 통신",
      danger: "평문 세션·계정 노출, 웹 취약점(주입·XSS) 표면이 인터넷에 그대로 열림",
      policy: "인터넷 인바운드 차단 후 443 HTTPS로 전환·리다이렉트. 필요 시 WAF 경유 허용" },
    { p: "88", s: 88, e: 88, svc: "Kerberos", ko: "Kerberos 인증 (KDC)", proto: "TCP/UDP", risk: "medium", tags: "인증 ad kerberos",
      purpose: "AD 인증 티켓 발급과 갱신 (KDC)",
      danger: "Kerberoasting·AS-REP Roasting 오프라인 크래킹 표적, 선인증 불필요 계정 노출",
      policy: "도메인 내 PC·서버에서 DC(KDC)로만 허용. 인터넷·타 VLAN 출발 차단" },
    { p: "110", s: 110, e: 110, svc: "POP3", ko: "POP3 메일 수신(평문)", proto: "TCP", risk: "high", tags: "메일 pop3",
      purpose: "레거시 POP3 메일 수신",
      danger: "평문 계정·메일 전송으로 유출 위험이 크고 단순 비밀번호 대입 표적이 됨",
      policy: "차단하고 POP3S(995)로 전환. 불가피하면 TLS 강제와 메일 서버 IP만 허용" },
    { p: "111", s: 111, e: 111, svc: "rpcbind", ko: "RPC 포트매퍼", proto: "TCP/UDP", risk: "high", tags: "rpc nfs 유닉스",
      purpose: "RPC 서비스 번호 조회 (NFS·NIS 연동)",
      danger: "외부 노출 시 NFS 등 RPC 서비스 목록이 그대로 드러나 공격 표적이 됨",
      policy: "전 구간 차단. RPC 기반 서비스는 내부 전용 VLAN으로 격리" },
    { p: "123", s: 123, e: 123, svc: "NTP", ko: "NTP 시간 동기화", proto: "UDP", risk: "medium", tags: "시간 ntp",
      purpose: "시간 동기화 (NTP 서버와 클라이언트)",
      danger: "증폭 DDoS 반사구, 위조 시간 응답으로 로그 시각·인증서 검증 왜곡",
      policy: "내부 NTP 서버로만 허용하고 인터넷 직접 동기화 차단. 외부는 인증·통제 서버만" },
    { p: "135", s: 135, e: 135, svc: "MSRPC", ko: "Windows RPC 엔드포인트 매퍼", proto: "TCP", risk: "high", tags: "원격접속 windows rpc",
      purpose: "Windows RPC 엔드포인트 매퍼 (원격 관리·DCOM 연동)",
      danger: "외부 노출 시 원격 서비스 접근·DCOM 악용, 웜과 측면 이동의 단골 경로",
      policy: "인터넷·타 VLAN 차단. Windows 관리 서버에서만 제한 허용하고 로컬 방화벽 병행" },
    { p: "137-139", s: 137, e: 139, svc: "NetBIOS", ko: "NetBIOS 이름·세션 서비스", proto: "TCP/UDP", risk: "high", tags: "파일공유 windows netbios",
      purpose: "NetBIOS 이름·세션·데이터그램 서비스",
      danger: "SMB 연계 공유 탈취·NTLM 릴레이 공격, 내부 호스트 정보 노출",
      policy: "전 구간 차단. SMB가 필요하면 445를 관리 VLAN 내 서버 간에만 허용" },
    { p: "143", s: 143, e: 143, svc: "IMAP", ko: "IMAP 메일함 조회(평문)", proto: "TCP", risk: "high", tags: "메일 imap",
      purpose: "IMAP 메일함 읽기 (레거시 평문)",
      danger: "평문 계정·메일 내용 노출, STARTTLS 미설정 시 세션 탈취 위험",
      policy: "차단하고 IMAPS(993)로 전환. 내부 메일 서버에서 TLS 강제 후 사용자 VLAN만 허용" },
    { p: "161", s: 161, e: 161, svc: "SNMP", ko: "SNMP 상태 조회·설정", proto: "UDP", risk: "high", tags: "관리 장비 snmp",
      purpose: "SNMP 에이전트 상태 조회·설정 (v1/v2c/v3)",
      danger: "기본 커뮤니티 문자열 유출, v2c 평문 통신으로 장비 설정·계정 정보 노출",
      policy: "인터넷 차단. SNMPv3 인증·암호화로만 관리 서버에서 장비 방향으로 허용" },
    { p: "162", s: 162, e: 162, svc: "SNMP Trap", ko: "SNMP 트랩 알림 수신", proto: "UDP", risk: "medium", tags: "관제 장비 snmp",
      purpose: "SNMP 트랩·인포메이션 알림 수신",
      danger: "위조 트랩으로 관제 오탐 유발, 평문 수신 시 장비 정보 노출",
      policy: "장비에서 SNMP 매니저 서버로만 수신 허용. SNMPv3 인증 트랩으로 제한" },
    { p: "179", s: 179, e: 179, svc: "BGP", ko: "BGP 라우팅 피어링", proto: "TCP", risk: "medium", tags: "라우팅 네트워크 bgp",
      purpose: "BGP 라우팅 정보 교환 (라우터 간)",
      danger: "피어링 설정 오류·인증 미사용 시 경로 하이재킹과 라우팅 정보 노출",
      policy: "전용 피어링망에서 지정 이웃 라우터와만 허용. 인터넷·사무망 차단" },
    { p: "389", s: 389, e: 389, svc: "LDAP", ko: "LDAP 디렉터리 조회·인증", proto: "TCP/UDP", risk: "high", tags: "인증 ad ldap",
      purpose: "디렉터리 서비스 조회·인증 (AD·OpenLDAP)",
      danger: "평문 바인드 자격 증명 노출, 익명 조회로 계정·조직 구조 유출",
      policy: "인터넷 차단. 내부에서도 LDAPS(636)로 전환하고 도메인 컨트롤러 방향만 허용" },
    { p: "443", s: 443, e: 443, svc: "HTTPS", ko: "HTTPS 웹·API (TLS)", proto: "TCP", risk: "normal", tags: "웹 https tls",
      purpose: "암호화된 웹·API 서비스 (TLS)",
      danger: "웹 취약점·잘못된 TLS 설정·오픈 프록시, 악성 C2 통신 은폐 채널로도 사용",
      policy: "아웃바운드는 프록시·보안 게이트웨이 경유. 인바운드는 필요 서비스만 WAF 경유" },
    { p: "445", s: 445, e: 445, svc: "SMB", ko: "SMB 파일·프린터 공유", proto: "TCP", risk: "high", tags: "파일공유 windows smb 랜섬웨어",
      purpose: "Windows 파일·프린터 공유와 IPC 통신",
      danger: "EternalBlue 등 원격 실행 취약점, 랜섬웨어 확산·자격 증명 탈취 동맥",
      policy: "인터넷·VLAN 간 전면 차단. 서버 간 필요 시 관리 VLAN·지정 IP만 허용" },
    { p: "465", s: 465, e: 465, svc: "SMTPS", ko: "TLS SMTP 메일 제출", proto: "TCP", risk: "normal", tags: "메일 smtp tls",
      purpose: "TLS로 암호화된 SMTP 메일 제출",
      danger: "인증 정보 유출은 적으나 계정 탈취 시 스팸 발송 경유지로 악용될 수 있음",
      policy: "메일 서버에서만 허용하고 사용자 VLAN만 접속. 발송 속도 제한과 인증 필수" },
    { p: "514", s: 514, e: 514, svc: "Syslog", ko: "Syslog 원격 로그", proto: "UDP", risk: "medium", tags: "로그 syslog 관제",
      purpose: "장비·서버 로그 원격 전송",
      danger: "평문 로그로 계정·IP·설정 정보 노출, 위조 로그 주입으로 감사 신뢰 훼손",
      policy: "장비·서버에서 로그 수집 서버로만 허용. 가능하면 TCP 6514(TLS)로 전환" },
    { p: "587", s: 587, e: 587, svc: "SMTP Submission", ko: "SMTP 메일 제출 (STARTTLS)", proto: "TCP", risk: "normal", tags: "메일 smtp",
      purpose: "메일 클라이언트의 인증 메일 제출 (STARTTLS)",
      danger: "계정 탈취 시 대량 스팸 발송 경유지, TLS 미사용 시 자격 증명 노출",
      policy: "메일 서버에서만 허용하고 STARTTLS·인증 강제. 발송량 제한과 사내 사용자만 허용" },
    { p: "636", s: 636, e: 636, svc: "LDAPS", ko: "TLS LDAP 디렉터리", proto: "TCP", risk: "normal", tags: "인증 ad ldap tls",
      purpose: "TLS로 암호화된 LDAP 디렉터리 조회·인증",
      danger: "인증서 검증 미설정·취약 TLS 허용 시 중간자 공격으로 자격 증명 탈취 가능",
      policy: "인터넷 차단. 내부 서버에서 도메인 컨트롤러로만 허용하고 TLS 1.2 이상 강제" },
    { p: "873", s: 873, e: 873, svc: "rsync", ko: "rsync 파일 동기화", proto: "TCP", risk: "high", tags: "파일공유 백업 rsync",
      purpose: "rsync 파일 동기화 서버 데몬",
      danger: "무인증 동기화·설정 오류로 파일 전체 열람·덮어쓰기 가능, 취약점 표적",
      policy: "전 구간 차단. 백업 서버 간 SSH 터널(rsync -e ssh)로 대체하고 필요 IP만 허용" },
    { p: "993", s: 993, e: 993, svc: "IMAPS", ko: "TLS IMAP 메일함", proto: "TCP", risk: "normal", tags: "메일 imap tls",
      purpose: "TLS로 암호화된 IMAP 메일함 접속",
      danger: "탈취 계정을 통한 대량 수집, 취약 TLS 설정·레거시 클라이언트 사용 시 노출",
      policy: "메일 서버에서만 허용하고 사용자 VLAN만 접속. TLS 1.2 이상, 이상 로그인 모니터링" },
    { p: "995", s: 995, e: 995, svc: "POP3S", ko: "TLS POP3 메일 수신", proto: "TCP", risk: "normal", tags: "메일 pop3 tls",
      purpose: "TLS로 암호화된 POP3 메일 수신",
      danger: "자격 증명 탈취 시 메일 전체 유출, 레거시 클라이언트의 취약 TLS 사용",
      policy: "메일 서버에서만 허용하고 사용자 VLAN만 접속. 가능하면 IMAPS(993)로 통합" },
    { p: "1080", s: 1080, e: 1080, svc: "SOCKS", ko: "SOCKS 프록시", proto: "TCP", risk: "high", tags: "프록시 우회 socks",
      purpose: "SOCKS 프록시 (내부망 바깥 접속 우회·터널링)",
      danger: "무인증 오픈 프록시로 내부망 우회·외부 스캔 경유지, 트래픽 추적 불가",
      policy: "전 구간 차단. 우회 통신이 필요한 업무는 승인된 게이트웨이·VPN으로만 허용" },
    { p: "1194", s: 1194, e: 1194, svc: "OpenVPN", ko: "OpenVPN 원격 접속 VPN", proto: "UDP", risk: "medium", tags: "원격접속 vpn openvpn",
      purpose: "OpenVPN 원격 접속 VPN 기본 포트",
      danger: "취약 인증서·구버전 서버 익스플로이트, 기업 VPN 경유 랜섬웨어 침투 경로",
      policy: "인터넷에서 VPN 전용 장비로만 허용. MFA·최신 TLS와 인증서 폐기 절차 유지" },
    { p: "1433", s: 1433, e: 1433, svc: "MSSQL", ko: "Microsoft SQL Server", proto: "TCP", risk: "high", tags: "데이터베이스 db mssql",
      purpose: "Microsoft SQL Server 데이터베이스 접속",
      danger: "sa 계정 무차별 대입·xp_cmdshell 악용, 랜섬웨어의 주요 초기 침투 경로",
      policy: "인터넷 차단. 애플리케이션 서버 IP에서만 허용하고 DB 전용 VLAN으로 격리" },
    { p: "1521", s: 1521, e: 1521, svc: "Oracle", ko: "Oracle DB 리스너", proto: "TCP", risk: "high", tags: "데이터베이스 db oracle",
      purpose: "Oracle 데이터베이스 리스너·TNS 접속",
      danger: "기본 제공 계정의 취약 비밀번호, 리스너 버전 노출·구버전 취약점",
      policy: "인터넷 차단. 업무 애플리케이션 서버에서만 허용하고 패치·비밀번호 정책 유지" },
    { p: "1723", s: 1723, e: 1723, svc: "PPTP", ko: "PPTP VPN (레거시)", proto: "TCP", risk: "high", tags: "원격접속 vpn pptp",
      purpose: "PPTP VPN 터널 제어 (레거시)",
      danger: "인증 프로토콜이 이미 깨져 있어 오프라인으로 자격 증명 복구가 가능함",
      policy: "전 구간 차단. IPsec IKEv2·WireGuard·SSL VPN 등 현대 VPN으로 교체" },
    { p: "1883", s: 1883, e: 1883, svc: "MQTT", ko: "MQTT 메시지 브로커", proto: "TCP", risk: "medium", tags: "iot 메시징 mqtt",
      purpose: "MQTT IoT·메시지 브로커 통신 (비암호화)",
      danger: "브로커 무인증 시 센서·제어 명령 위조, 평문 페이로드 노출",
      policy: "인터넷 차단. IoT 전용 VLAN에서 브로커로만 허용하고 TLS(8883)·인증 필수" },
    { p: "2049", s: 2049, e: 2049, svc: "NFS", ko: "NFS 파일 시스템 공유", proto: "TCP/UDP", risk: "high", tags: "파일공유 nfs 스토리지",
      purpose: "NFS 파일 시스템 공유",
      danger: "스푸핑·권한 상승·공유 마운트를 통한 파일 탈취, rpcbind 결합 노출 위험",
      policy: "인터넷 차단. 승인된 클라이언트 IP와 내부 스토리지 VLAN 간에만 허용" },
    { p: "2375", s: 2375, e: 2375, svc: "Docker API", ko: "Docker 데몬 API (비암호화)", proto: "TCP", risk: "high", tags: "컨테이너 docker api",
      purpose: "Docker 데몬 원격 API (비암호화)",
      danger: "무인증 API 노출 시 컨테이너 생성으로 호스트 루트 권한 탈취 가능",
      policy: "전 구간 차단. 원격 제어가 필요하면 TLS(2376)와 인증서·네트워크 분리 적용" },
    { p: "2376", s: 2376, e: 2376, svc: "Docker TLS", ko: "Docker 데몬 API (TLS)", proto: "TCP", risk: "medium", tags: "컨테이너 docker api tls",
      purpose: "TLS로 보호된 Docker 데몬 원격 API",
      danger: "클라이언트 인증서 유출 시 컨테이너 탈취·호스트 장악, 취약 TLS 설정 위험",
      policy: "관리 서버 IP에서만 허용. 상호 TLS 인증서 검증과 최소 권한 계정 유지" },
    { p: "3128", s: 3128, e: 3128, svc: "Squid Proxy", ko: "HTTP 프록시 캐시", proto: "TCP", risk: "medium", tags: "프록시 웹 squid",
      purpose: "HTTP 프록시 캐시 (Squid 기본 포트)",
      danger: "무인증 오픈 프록시로 외부에서 내부망 경유·익명 접속 가능",
      policy: "인터넷·타 VLAN 차단. 사내 사용자 VLAN에서만 허용하고 인증·ACL 설정" },
    { p: "3306", s: 3306, e: 3306, svc: "MySQL", ko: "MySQL·MariaDB", proto: "TCP", risk: "high", tags: "데이터베이스 db mysql",
      purpose: "MySQL·MariaDB 데이터베이스 접속",
      danger: "root 원격 로그인·덤프 유출, 무차별 대입 공격 표적",
      policy: "인터넷 차단. 웹·앱 서버 IP에서만 허용하고 DB 전용 VLAN에 배치" },
    { p: "3389", s: 3389, e: 3389, svc: "RDP", ko: "Windows 원격 데스크톱", proto: "TCP/UDP", risk: "high", tags: "원격접속 windows rdp",
      purpose: "Windows 원격 데스크톱 (원격 관리)",
      danger: "BlueKeep·무차별 대입·탈취 계정 악용, 랜섬웨어 침투의 대표 통로",
      policy: "인터넷 차단. 점프호스트·관리망을 경유한 특정 IP만 허용하고 NLA·MFA 적용" },
    { p: "4369", s: 4369, e: 4369, svc: "EPMD", ko: "Erlang EPMD 노드 해석", proto: "TCP", risk: "medium", tags: "메시징 erlang rabbitmq",
      purpose: "Erlang·RabbitMQ 노드 이름 해석 포트",
      danger: "노출 시 클러스터 노드 구조 노출, 위조 노드 등록으로 메시징 장악 가능",
      policy: "인터넷 차단. 클러스터 노드 간 내부 통신만 허용하고 외부 인터페이스 바인딩 차단" },
    { p: "4444", s: 4444, e: 4444, svc: "Metasploit", ko: "Metasploit 핸들러·백도어", proto: "TCP", risk: "high", tags: "악성코드 침해 c2",
      purpose: "Metasploit 기본 리스너·알려진 백도어 포트",
      danger: "실제 백도어·침해 지표로 쓰이는 대표 포트, 악성코드 C2 채널 가능성",
      policy: "전 구간 차단. 이 포트의 인바운드·아웃바운드 연결은 즉시 차단하고 침해 조사" },
    { p: "5432", s: 5432, e: 5432, svc: "PostgreSQL", ko: "PostgreSQL 데이터베이스", proto: "TCP", risk: "high", tags: "데이터베이스 db postgresql",
      purpose: "PostgreSQL 데이터베이스 접속",
      danger: "trust 인증 오설정·기본 계정 취약 비밀번호, SQL 인젝션 이후 데이터 탈취",
      policy: "인터넷 차단. 애플리케이션 서버에서만 허용하고 scram-sha-256 인증·SSL 적용" },
    { p: "5601", s: 5601, e: 5601, svc: "Kibana", ko: "Kibana 대시보드", proto: "TCP", risk: "medium", tags: "웹 관제 elk kibana",
      purpose: "Kibana 대시보드 (Elasticsearch 연동)",
      danger: "무인증 대시보드 노출 시 로그·사용자 정보 열람, 알려진 RCE 취약점 표적",
      policy: "인터넷 차단. 사내 관리자·관제 VLAN에서만 허용하고 인증·역프록시 적용" },
    { p: "5672", s: 5672, e: 5672, svc: "AMQP", ko: "AMQP 메시지 브로커", proto: "TCP", risk: "medium", tags: "메시징 rabbitmq amqp",
      purpose: "RabbitMQ 등 AMQP 메시지 브로커 통신",
      danger: "기본 guest 계정·무인증 접속 시 메시지 탈취·위조, 관리 API 연계 위험",
      policy: "인터넷 차단. 애플리케이션 서버에서만 허용하고 guest 원격 접속 차단·TLS 사용" },
    { p: "5900", s: 5900, e: 5900, svc: "VNC", ko: "VNC 원격 화면 제어", proto: "TCP", risk: "high", tags: "원격접속 vnc",
      purpose: "VNC 원격 화면 제어 (5899~5900대)",
      danger: "약한 비밀번호·무인증 노출 시 화면 탈취·원격 조작, 암호화 부재",
      policy: "인터넷 차단. SSH 터널·VPN 경유로만 접속하고 VNC 인증·화면 잠금 정책 적용" },
    { p: "5985", s: 5985, e: 5985, svc: "WinRM HTTP", ko: "WinRM 원격 관리 (비암호화)", proto: "TCP", risk: "high", tags: "원격접속 windows winrm",
      purpose: "Windows 원격 관리 (WinRM 비암호화)",
      danger: "평문 자격 증명·원격 명령 실행, 자격 증명 탈취 시 도메인 전체 횡적 이동",
      policy: "인터넷·VLAN 간 차단. 관리 서버에서만 5986(HTTPS)으로 허용하고 계정 최소화" },
    { p: "5986", s: 5986, e: 5986, svc: "WinRM HTTPS", ko: "WinRM 원격 관리 (TLS)", proto: "TCP", risk: "medium", tags: "원격접속 windows winrm tls",
      purpose: "TLS로 보호된 Windows 원격 관리 (WinRM)",
      danger: "관리 계정 탈취 시 원격 명령 실행, 취약 인증서·구버전 프로토콜 사용 위험",
      policy: "인터넷 차단. 관리 서버·점프호스트 IP에서만 허용하고 TLS 인증서 검증 적용" },
    { p: "6379", s: 6379, e: 6379, svc: "Redis", ko: "Redis 인메모리 저장소", proto: "TCP", risk: "high", tags: "데이터베이스 db 캐시 redis",
      purpose: "Redis 인메모리 데이터 저장소",
      danger: "무인증 기본 설정 시 키 탈취·설정 변경·악성 모듈 적재로 원격 실행 가능",
      policy: "인터넷 차단. 앱 서버에서만 허용하고 requirepass·protected-mode·ACL 적용" },
    { p: "6443", s: 6443, e: 6443, svc: "Kubernetes API", ko: "Kubernetes API 서버", proto: "TCP", risk: "high", tags: "컨테이너 k8s kubernetes api",
      purpose: "Kubernetes API 서버 (kube-apiserver)",
      danger: "익명 인증·약한 토큰 노출 시 클러스터 전체 장악, RBAC 오설정 위험",
      policy: "인터넷 차단. 마스터·노드·관리자 VPN에서만 허용하고 익명 인증 비활성화·RBAC 최소화" },
    { p: "8080", s: 8080, e: 8080, svc: "HTTP-Alt", ko: "HTTP 대체·프록시 포트", proto: "TCP", risk: "medium", tags: "웹 http 프록시",
      purpose: "HTTP 대체 포트·개발 서버·웹 프록시",
      danger: "개발 서버·관리 콘솔이 인증 없이 노출되거나 방화벽 우회 통로로 쓰임",
      policy: "인터넷 인바운드 차단. 필요 서비스만 승인 후 443 HTTPS·역프록시 뒤로 배치" },
    { p: "8443", s: 8443, e: 8443, svc: "HTTPS-Alt", ko: "HTTPS 대체·관리 콘솔", proto: "TCP", risk: "normal", tags: "웹 https 관리",
      purpose: "HTTPS 대체 포트·관리 콘솔 TLS",
      danger: "관리 콘솔·테스트 서비스가 인터넷에 노출되면 취약점 표적이 되기 쉬움",
      policy: "인터넷 차단. 관리 콘솔은 관리망·VPN에서만 허용하고 인증·최신 TLS 적용" },
    { p: "8888", s: 8888, e: 8888, svc: "Jupyter", ko: "Jupyter Notebook", proto: "TCP", risk: "high", tags: "웹 개발 분석 jupyter",
      purpose: "Jupyter Notebook·JupyterHub 기본 포트",
      danger: "토큰 미설정·터미널 기능으로 원격 코드 실행, 노출 시 서버 장악으로 직결",
      policy: "인터넷 전면 차단. 내부 분석 VLAN에서만 허용하고 토큰·비밀번호·HTTPS 필수" },
    { p: "9090", s: 9090, e: 9090, svc: "Prometheus", ko: "Prometheus 모니터링", proto: "TCP", risk: "medium", tags: "관제 모니터링 prometheus 웹",
      purpose: "Prometheus 모니터링 서버·관리 UI",
      danger: "무인증 메트릭·설정 조회로 내부 구조 노출, 관리 API 악용 가능",
      policy: "인터넷 차단. 모니터링·관리 VLAN에서만 허용하고 역프록시 인증 적용" },
    { p: "9200", s: 9200, e: 9200, svc: "Elasticsearch", ko: "Elasticsearch REST API", proto: "TCP", risk: "high", tags: "데이터베이스 db 검색 elasticsearch 웹",
      purpose: "Elasticsearch REST API (데이터 조회·질의)",
      danger: "무인증 노출 시 전체 인덱스 탈취·삭제, 스크립트 질의를 통한 원격 실행",
      policy: "인터넷 차단. 업무 서버에서만 허용하고 인증·역프록시와 TLS 필수" },
    { p: "9300", s: 9300, e: 9300, svc: "Elasticsearch Transport", ko: "Elasticsearch 노드 간 통신", proto: "TCP", risk: "high", tags: "데이터베이스 elasticsearch 클러스터",
      purpose: "Elasticsearch 노드 간 클러스터 통신",
      danger: "내부 통신 노출 시 노드 위장·데이터 탈취, 구버전 원격 실행 취약점",
      policy: "인터넷·타 VLAN 차단. 클러스터 노드 간 내부망에서만 허용하고 TLS·인증 적용" },
    { p: "11211", s: 11211, e: 11211, svc: "Memcached", ko: "Memcached 캐시 서버", proto: "TCP/UDP", risk: "high", tags: "데이터베이스 캐시 memcached",
      purpose: "Memcached 캐시 서버 (TCP·UDP)",
      danger: "무인증 접속으로 캐시 데이터 유출, UDP 증폭 DDoS의 대표 반사구",
      policy: "인터넷 차단. 로컬·앱 서버에서만 허용하고 외부 바인딩·UDP 비활성화" },
    { p: "27017", s: 27017, e: 27017, svc: "MongoDB", ko: "MongoDB 데이터베이스", proto: "TCP", risk: "high", tags: "데이터베이스 db mongodb",
      purpose: "MongoDB 데이터베이스·mongod 접속",
      danger: "무인증 기본 설정 노출 시 전체 DB 탈취·삭제, 인터넷 스캔 봇 상습 표적",
      policy: "인터넷 차단. 앱 서버에서만 허용하고 인증(authorization)·TLS 활성화" }
  ];

  /* ---------------------------------------------------------
     포트 검색 보조 — 정규화(공백·특수문자 무시), 한글 초성, 유사어 사전
     --------------------------------------------------------- */
  var PORT_CHO = ["ㄱ","ㄲ","ㄴ","ㄷ","ㄸ","ㄹ","ㅁ","ㅂ","ㅃ","ㅅ","ㅆ","ㅇ","ㅈ","ㅉ","ㅊ","ㅋ","ㅌ","ㅍ","ㅎ"];
  var PORT_HANGUL_RUN = /[\uAC00-\uD7A3]+/g;

  // 소문자화 후 한글 음절·자모와 영숫자만 남긴다(띄어쓰기·특수문자 무시).
  function normalizePortText(text) {
    return String(text == null ? "" : text)
      .toLowerCase()
      .replace(/[^a-z0-9\uAC00-\uD7A3\u3131-\u3163]+/g, "");
  }

  // 한글 음절에서 초성만 뽑는다 (예: 원격 → ㅇㄱ).
  function portChosung(text) {
    var s = String(text == null ? "" : text);
    var out = "";
    for (var i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code >= 0xAC00 && code <= 0xD7A3) {
        out += PORT_CHO[Math.floor((code - 0xAC00) / 588)];
      }
    }
    return out;
  }

  function isChosungQuery(norm) {
    return /^[\u3131-\u314E]+$/.test(norm);
  }

  // 유사어(동의어) 사전: aliases 로 검색하면 targets(서비스명·포트)까지 함께 찾아 준다.
  var PORT_SYNONYMS = [
    { id: "remote", label: "원격 접속",
      aliases: ["원격","원격접속","원격접속도구","원격데스크톱","원격데스크탑","데스크톱","데스크탑","터미널","콘솔","셸","쉘","remote","desktop","terminal","console","shell"],
      targets: ["ssh","rdp","telnet","vnc","winrm","msrpc","22","3389","23","5900","5985","5986","135"] },
    { id: "file", label: "파일 공유·전송",
      aliases: ["파일","파일공유","폴더공유","윈도우공유","공유","파일전송","파일서버","전송","업로드","다운로드","file","fileshare","fileserver","share","upload","download","transfer"],
      targets: ["ftp","sftp","smb","cifs","nfs","tftp","rsync","netbios","20","21","22","445","2049","69","873","137","139"] },
    { id: "database", label: "데이터베이스·DB",
      aliases: ["디비","데이터베이스","데이타베이스","데이터","데이타","데이터저장소","저장소","캐시","db","sql","database","datastore","cache","dbms","rdbms","nosql","검색엔진"],
      targets: ["mysql","mariadb","postgres","postgresql","oracle","mssql","sql","db","redis","mongodb","elasticsearch","memcached","3306","5432","1521","1433","6379","27017","9200","9300","11211"] },
    { id: "mail", label: "메일(이메일)",
      aliases: ["메일","이메일","이멜","우편","송신","수신","메일서버","메일함","메일전송","메일송수신","mail","email","webmail"],
      targets: ["smtp","smtps","imap","imaps","pop3","pop3s","25","465","587","143","993","110","995"] },
    { id: "web", label: "웹·HTTP(S)",
      aliases: ["웹","홈","홈페이지","사이트","웹서버","웹서비스","웹사이트","웹앱","ssl","tls","인증서","web","website","homepage","site","webpage"],
      targets: ["80","443","8080","8443"] },
    { id: "dns", label: "DNS·도메인",
      aliases: ["도메인","네임서버","네임서버주소","이름조회","도메인네임","dns","domain","nameserver","resolver"],
      targets: ["dns","53"] },
    { id: "dhcp", label: "DHCP·IP 할당",
      aliases: ["아이피","아이피주소","ip주소","아이피할당","ip할당","주소할당","dhcp","ipaddress"],
      targets: ["dhcp","67","68"] },
    { id: "ntp", label: "NTP·시간 동기화",
      aliases: ["시간","시각","시간동기화","시각동기화","동기화","ntp","time","clock","timesync"],
      targets: ["ntp","123"] },
    { id: "log", label: "로그·Syslog",
      aliases: ["로그","로그수집","원격로그","감사로그","syslog","log","logging","audit"],
      targets: ["syslog","514"] },
    { id: "monitoring", label: "모니터링·관제",
      aliases: ["모니터링","관제","모니터","감시","상태조회","상태","성능","prometheus","kibana","grafana","elk","monitoring","monitor"],
      targets: ["snmp","prometheus","kibana","관제","161","162","9090","5601"] },
    { id: "management", label: "관리·운영",
      aliases: ["관리","운영","점검","장비관리","관리콘솔","admin","management"],
      targets: ["snmp","ldap","kerberos","161","162","389","636","88"] },
    { id: "auth", label: "인증·디렉터리",
      aliases: ["인증","로그인","계정","디렉터리","인증서버","액티브디렉터리","ad","ldap","kerberos","kdc","auth","authentication","login","directory"],
      targets: ["ldap","ldaps","kerberos","88","389","636"] },
    { id: "vpn", label: "VPN·터널",
      aliases: ["vpn","브이피엔","가상사설망","터널","터널링","wireguard","와이어가드","openvpn","오픈vpn","ipsec","아이피섹","pptp","l2tp","ikev2","sslvpn"],
      targets: ["vpn","openvpn","pptp","wireguard","ipsec","1194","1723"] },
    { id: "proxy", label: "프록시",
      aliases: ["프록시","대리서버","우회","socks","squid","proxy","proxyserver"],
      targets: ["proxy","socks","squid","1080","3128","8080"] },
    { id: "container", label: "컨테이너·쿠버네티스",
      aliases: ["컨테이너","도커","쿠버네티스","k8s","kubernetes","docker","container","pod","kube"],
      targets: ["docker","kubernetes","k8s","container","2375","2376","6443"] },
    { id: "firewall", label: "방화벽",
      aliases: ["방화벽","firewall"],
      targets: ["방화벽","firewall"] }
  ];

  var PORT_ALIAS_INDEX = {};
  var PORT_ALIAS_LIST = [];
  (function () {
    for (var i = 0; i < PORT_SYNONYMS.length; i++) {
      var syn = PORT_SYNONYMS[i];
      syn._targets = [];
      syn._hasMatch = null;
      for (var t = 0; t < syn.targets.length; t++) {
        var tn = normalizePortText(syn.targets[t]);
        if (!tn) continue;
        syn._targets.push({ num: /^\d+$/.test(tn) ? parseInt(tn, 10) : null, text: tn });
      }
      for (var a = 0; a < syn.aliases.length; a++) {
        var an = normalizePortText(syn.aliases[a]);
        if (!an) continue;
        if (!PORT_ALIAS_INDEX[an]) PORT_ALIAS_INDEX[an] = [];
        if (PORT_ALIAS_INDEX[an].indexOf(i) === -1) PORT_ALIAS_INDEX[an].push(i);
        var isHangul = /[\uAC00-\uD7A3]/.test(an);
        // 부분 일치 확장은 한글 2글자 이상, 영문 3글자 이상만 허용(짧은 영문 약어 오탐 방지)
        if ((isHangul && an.length >= 2) || (!isHangul && an.length >= 3)) {
          PORT_ALIAS_LIST.push({ key: an, idx: i });
        }
      }
    }
  })();

  function findContainedPortConcepts(norm) {
    var found = [];
    for (var i = 0; i < PORT_ALIAS_LIST.length; i++) {
      var entry = PORT_ALIAS_LIST[i];
      if (norm.length > entry.key.length && norm.indexOf(entry.key) !== -1) {
        if (found.indexOf(entry.idx) === -1) found.push(entry.idx);
      }
    }
    return found;
  }

  function portHaystack(item) {
    if (!item._hay) {
      item._hay = [item.p, item.svc, item.ko, item.proto, item.tags, item.purpose, item.danger, item.policy, RISK_LABEL[item.risk]]
        .join(" ").toLowerCase();
    }
    return item._hay;
  }

  // 공백·특수문자를 지운 검색 본문(띄어쓰기 무시 검색용)
  function portNormHaystack(item) {
    if (item._nhay == null) item._nhay = normalizePortText(portHaystack(item));
    return item._nhay;
  }

  // 서비스 정체성 필드(포트·서비스명·한글명·태그)만 정규화한 본문(유사어 확장 매칭용)
  function portPrimaryNorm(item) {
    if (item._pnorm == null) item._pnorm = normalizePortText([item.p, item.svc, item.ko, item.tags].join(" "));
    return item._pnorm;
  }

  function portChosungIndex(item) {
    if (item._cho == null) {
      var fields = [item.svc, item.ko, item.tags];
      var parts = [];
      for (var f = 0; f < fields.length; f++) {
        var words = String(fields[f] || "").match(PORT_HANGUL_RUN) || [];
        for (var w = 0; w < words.length; w++) {
          parts.push(portChosung(words[w]));
        }
      }
      item._cho = "|" + parts.join("|");
    }
    return item._cho;
  }

  function portConceptMatches(item, ci) {
    var targets = PORT_SYNONYMS[ci]._targets;
    for (var i = 0; i < targets.length; i++) {
      var t = targets[i];
      if (t.num !== null) {
        if (item.s <= t.num && t.num <= item.e) return true;
      } else if (portPrimaryNorm(item).indexOf(t.text) !== -1) {
        return true;
      }
    }
    return false;
  }

  function portConceptHasAnyMatch(ci) {
    var syn = PORT_SYNONYMS[ci];
    if (syn._hasMatch == null) {
      var any = false;
      for (var i = 0; i < PORTS.length; i++) {
        if (portConceptMatches(PORTS[i], ci)) { any = true; break; }
      }
      syn._hasMatch = any;
    }
    return syn._hasMatch;
  }

  function buildPortTerm(rawToken) {
    var raw = String(rawToken == null ? "" : rawToken).trim();
    var norm = normalizePortText(raw);
    if (!norm) return null;
    // 숫자만 입력한 경우: 포트 번호/범위 일치만 인정(예: 3389, 137→137-139)
    if (/^\d+$/.test(raw)) {
      return { raw: raw, norm: norm, num: parseInt(raw, 10), chosung: null, concepts: [], viaPartial: false };
    }
    var concepts = [];
    var viaPartial = false;
    if (PORT_ALIAS_INDEX[norm]) concepts = PORT_ALIAS_INDEX[norm].slice();
    var cho = isChosungQuery(norm) ? norm : null;
    if (!concepts.length && !cho) {
      var direct = false;
      for (var i = 0; i < PORTS.length; i++) {
        if (portNormHaystack(PORTS[i]).indexOf(norm) !== -1) { direct = true; break; }
      }
      // 직접 일치하는 포트가 없을 때만 합성어·변형어를 유사어로 풀어 본다(예: 원격데스크탑, 메일보내기)
      if (!direct) {
        concepts = findContainedPortConcepts(norm);
        if (concepts.length) viaPartial = true;
      }
    }
    return { raw: raw, norm: norm, num: null, chosung: cho, concepts: concepts, viaPartial: viaPartial };
  }

  function portQueryPlan(query) {
    var raw = String(query == null ? "" : query).trim();
    if (!raw) return [];
    var rawTokens = raw.split(/\s+/);
    // "원격 접속", "데이터 베이스", "ㅇ ㄱ" 처럼 띄어 쓴 유사어·초성은 한 구절로 묶는다.
    var fullNorm = normalizePortText(raw);
    if (rawTokens.length > 1 && fullNorm && (PORT_ALIAS_INDEX[fullNorm] || isChosungQuery(fullNorm))) {
      rawTokens = [raw];
    }
    var plan = [];
    for (var i = 0; i < rawTokens.length; i++) plan.push(buildPortTerm(rawTokens[i]));
    return plan;
  }

  function portTermMatches(item, term) {
    if (!term) return false;
    if (term.num !== null) return item.s <= term.num && term.num <= item.e;
    if (portNormHaystack(item).indexOf(term.norm) !== -1) return true;
    if (term.chosung && portChosungIndex(item).indexOf("|" + term.chosung) !== -1) return true;
    for (var c = 0; c < term.concepts.length; c++) {
      if (portConceptMatches(item, term.concepts[c])) return true;
    }
    return false;
  }

  /* 서비스 정체성(포트 번호·서비스명·한글명·태그)으로 직접 일치하는지 —
     방화벽 정책·용도 설명 본문에만 우연히 걸린 항목과 구분해 상단에 정렬한다 */
  function portTermMatchesPrimary(item, term) {
    if (!term) return false;
    if (term.num !== null) return item.s <= term.num && term.num <= item.e;
    if (portPrimaryNorm(item).indexOf(term.norm) !== -1) return true;
    if (term.chosung && portChosungIndex(item).indexOf("|" + term.chosung) !== -1) return true;
    for (var c = 0; c < term.concepts.length; c++) {
      if (portConceptMatches(item, term.concepts[c])) return true;
    }
    return false;
  }

  function searchPorts(query, riskFilter) {
    var plan = portQueryPlan(query);
    var rf = riskFilter || "all";
    var direct = [];
    var bodyOnly = [];
    for (var p = 0; p < PORTS.length; p++) {
      var item = PORTS[p];
      if (rf !== "all" && item.risk !== rf) continue;
      var matched = true;
      var primary = true;
      for (var i = 0; i < plan.length; i++) {
        if (!portTermMatches(item, plan[i])) { matched = false; break; }
        if (!portTermMatchesPrimary(item, plan[i])) primary = false;
      }
      if (!matched) continue;
      if (primary) direct.push(item); else bodyOnly.push(item);
    }
    /* 서비스명·포트·태그 직접 일치 → 상단, 정책·설명 본문만 매칭 → 하단 (각각 원래 순서 유지) */
    return direct.concat(bodyOnly);
  }

  // 검색창 아래 안내 문구(유사어·초성으로 풀린 검색어). 화면에는 textContent 로만 넣는다.
  function portSearchHint(query) {
    var plan = portQueryPlan(query);
    var notes = [];
    for (var i = 0; i < plan.length; i++) {
      var term = plan[i];
      if (!term) continue;
      var labels = [];
      for (var c = 0; c < term.concepts.length; c++) {
        var ci = term.concepts[c];
        if (portConceptHasAnyMatch(ci)) {
          var lbl = PORT_SYNONYMS[ci].label;
          if (labels.indexOf(lbl) === -1) labels.push(lbl);
        }
      }
      if (labels.length) {
        notes.push((term.viaPartial ? "부분 유사어" : "유사어") + " \"" + term.raw + "\" → " + labels.join(" · "));
      }
      if (term.chosung) {
        notes.push("초성 검색: \"" + term.raw + "\"");
      }
    }
    return notes;
  }

  /* ---------------------------------------------------------
     포트 추천 검색어 — 첫 글자(완성형·초성·영문·숫자) 1자부터 후보 칩 제공
     --------------------------------------------------------- */
  var PORT_SUGGEST_LIMIT = 8;
  var PORT_SUGGEST_POOL = null;

  function portSuggestPrioLess(a, b) {
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return a[i] < b[i];
    }
    return false;
  }

  // 추천 후보 풀: ① 유사어 대표 별칭 ② 공백 없는 서비스명 ③ 나머지 유사어 별칭
  // ④ 포트 태그 낱말 ⑤ 포트 번호. 같은 낱말은 더 높은 순위 하나만 남기고,
  // 실제 검색 결과가 1건 이상 있는 후보만 추천한다(빈 결과 칩 방지).
  function buildPortSuggestPool() {
    var best = {};
    function add(term, prio) {
      var display = String(term == null ? "" : term).trim();
      var key = normalizePortText(display);
      if (!key) return;
      var prev = best[key];
      if (prev && !portSuggestPrioLess(prio, prev.prio)) return;
      // 초성 추천은 한글로 시작하는 낱말만 대상으로 한다(예: "ip주소"는 초성으론 뽑지 않음)
      var hangul = /^[\uAC00-\uD7A3]/.test(key);
      best[key] = {
        term: display,
        key: key,
        hangul: hangul,
        cho: hangul ? portChosung(key) : "",
        prio: prio
      };
    }
    var i, a, idx, syn;
    // ① 유사어 사전의 대표 별칭(첫 번째 항목): 원격, 파일, 디비, 메일, 웹, 도메인 …
    for (i = 0; i < PORT_SYNONYMS.length; i++) {
      add(PORT_SYNONYMS[i].aliases[0], [0, i, 0]);
    }
    // ② 공백 없는 서비스명: ssh, rdp, ftp, smb, http, https, dns, smtp, mysql, redis …
    for (i = 0; i < PORTS.length; i++) {
      var svc = String(PORTS[i].svc || "").trim();
      if (svc && !/\s/.test(svc)) add(svc.toLowerCase(), [1, i, 0]);
    }
    // ③ 나머지 유사어 별칭(별칭 순번 → 사전 순서): 원격접속, 데이터베이스, 도커, 쿠버네티스 …
    for (i = 0; i < PORT_SYNONYMS.length; i++) {
      syn = PORT_SYNONYMS[i];
      for (a = 1; a < syn.aliases.length; a++) add(syn.aliases[a], [2, a, i]);
    }
    // ④ 포트 태그 낱말(2자 이상): windows, 랜섬웨어, 관제 …
    for (i = 0; i < PORTS.length; i++) {
      var tags = String(PORTS[i].tags || "").split(/\s+/);
      for (idx = 0; idx < tags.length; idx++) {
        if (tags[idx] && tags[idx].length >= 2) add(tags[idx], [3, i, idx]);
      }
    }
    // ⑤ 포트 번호(범위 포함): 22, 443, 3389, 137-139 …
    for (i = 0; i < PORTS.length; i++) add(PORTS[i].p, [4, i, 0]);

    var list = [];
    for (var k in best) {
      if (Object.prototype.hasOwnProperty.call(best, k)) list.push(best[k]);
    }
    list.sort(function (x, y) {
      if (portSuggestPrioLess(x.prio, y.prio)) return -1;
      if (portSuggestPrioLess(y.prio, x.prio)) return 1;
      return 0;
    });
    var valid = [];
    for (i = 0; i < list.length; i++) {
      if (searchPorts(list[i].term, "all").length > 0) valid.push(list[i]);
    }
    return valid;
  }

  function portSuggestPool() {
    if (PORT_SUGGEST_POOL == null) PORT_SUGGEST_POOL = buildPortSuggestPool();
    return PORT_SUGGEST_POOL;
  }

  // 입력값 1자 이상으로 시작하는 추천 검색어를 최대 limit개 돌려준다.
  //  - 완성형 한글·영문·숫자: 정규화 접두사 일치(원 → 원격, 원격접속 / s → ssh, smtps / 3 → 3128, 3306)
  //  - 한글 초성 자모만: 초성 접두사 일치(ㄷ → 디비, 데이터베이스, 도메인, 도커)
  //  - 입력값과 완전히 같은 후보는 뺀다(남는 후보가 없으면 빈 배열 → 칩 영역 숨김)
  function portSearchSuggestions(query, limit) {
    var raw = String(query == null ? "" : query).trim();
    if (!raw) return [];
    var norm = normalizePortText(raw);
    if (!norm) return [];
    var max = (typeof limit === "number" && limit > 0) ? limit : PORT_SUGGEST_LIMIT;
    var pool = portSuggestPool();
    var chosungOnly = isChosungQuery(norm);
    var out = [];
    for (var i = 0; i < pool.length && out.length < max; i++) {
      var c = pool[i];
      if (chosungOnly) {
        if (c.hangul && c.cho.indexOf(norm) === 0 && c.key !== norm) out.push(c.term);
      } else if (c.key.indexOf(norm) === 0 && c.key !== norm) {
        out.push(c.term);
      }
    }
    return out;
  }

  /* =========================================================
     3. 관제·로그 IOC 추출기
     ========================================================= */
  var TLD_PATTERN = "com|net|org|edu|gov|mil|int|info|biz|name|pro|aero|coop|museum|io|ai|app|dev|cloud|tech|online|site|xyz|top|club|shop|store|blog|me|tv|cc|pw|ws|su|ru|cn|jp|kr|kp|tw|hk|sg|uk|de|fr|it|es|nl|br|in|au|ca|us|ch|se|no|fi|pl|tr|vn|th|ph|id|my|mx|ar|za|il|ir|pk|ua|kz|click|link|live|life|world|space|website|digital|network|systems|services|solutions|support|email|download|stream|icu|vip|win|bid|loan|work|today|news|review|host|press|design|agency|company|group|team|tools|zone|wiki|page|local|lan|internal|corp|home|arpa|onion|example|test|invalid";
  /* 밑줄(_)은 호스트 이름에 쓸 수 없으므로 경계 문자로 취급한다 — bad_domain.com 에서 domain.com 만 떼어내지 않는다 */
  var DOMAIN_RE = new RegExp("(^|[^a-z0-9._\\-@])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:" + TLD_PATTERN + "))(?=$|[^a-z0-9._\\-])", "gi");
  var URL_RE = /https?:\/\/[^\s<>"'\u0060\\]+/gi;
  var IPV4_RE = /\d{1,3}(?:\.\d{1,3}){3}/g;
  var HEX_RUN_RE = /[0-9a-fA-F]{32,}/g;

  function normalizeDefang(text) {
    return String(text)
      .replace(/hxxps/gi, "https")
      .replace(/hxxp/gi, "http")
      .replace(/\[:\/\/\]/g, "://")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\{\.\}/g, ".")
      .replace(/\[:\]/g, ":");
  }

  function isAlnum(ch) { return /[0-9a-zA-Z]/.test(ch); }
  function isHexChar(ch) { return /[0-9a-fA-F]/.test(ch); }

  function extractIocsFromNormalized(src, excludePrivate) {
    var ips = [];
    var domains = [];
    var urls = [];
    var hashes = [];
    var excludedIps = [];
    var seenIp = {}, seenDomain = {}, seenUrl = {}, seenHash = {}, seenExcluded = {};
    var ipPublic = 0, ipPrivate = 0;
    var m;

    // IPv4
    IPV4_RE.lastIndex = 0;
    while ((m = IPV4_RE.exec(src)) !== null) {
      var val = m[0];
      var idx = m.index;
      var before = idx > 0 ? src.charAt(idx - 1) : "";
      var after = idx + val.length < src.length ? src.charAt(idx + val.length) : "";
      if (before && (isAlnum(before) || before === ".")) continue;
      if (after && (isAlnum(after) || after === ".")) continue;
      var parts = val.split(".");
      var ok = true, intVal = 0;
      for (var i = 0; i < 4; i++) {
        if (parts[i].length > 1 && parts[i].charAt(0) === "0") { ok = false; break; }
        var num = parseInt(parts[i], 10);
        if (num < 0 || num > 255) { ok = false; break; }
        intVal = intVal * 256 + num;
      }
      if (!ok) continue;
      intVal = intVal >>> 0;
      var kind = classifyIp(intVal);
      if (excludePrivate && !kind.isPublic) {
        if (!seenExcluded[val]) { seenExcluded[val] = true; excludedIps.push(val); }
        continue;
      }
      if (seenIp[val]) continue;
      seenIp[val] = true;
      if (kind.isPublic) ipPublic++; else ipPrivate++;
      ips.push({ value: val, intVal: intVal, kind: kind, isPublic: kind.isPublic });
    }

    // URLs (도메인보다 먼저 뽑아 두고, 본문에서 URL 부분은 도메인 중복만 허용)
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(src)) !== null) {
      var u = m[0];
      // 끝에 붙은 문장부호 제거
      while (/[.,;:!?'"\]}>]$/.test(u)) u = u.slice(0, -1);
      while (u.charAt(u.length - 1) === ")" && (u.split("(").length < u.split(")").length)) u = u.slice(0, -1);
      if (!/^https?:\/\/[^\s/]+/i.test(u)) continue;
      var host = u.replace(/^https?:\/\//i, "").split(/[\/?#]/)[0];
      if (!host || host.charAt(0) === ".") continue;
      if (seenUrl[u]) continue;
      seenUrl[u] = true;
      urls.push(u);
    }

    // 도메인
    DOMAIN_RE.lastIndex = 0;
    while ((m = DOMAIN_RE.exec(src)) !== null) {
      var d = m[2].toLowerCase();
      // 정규식의 leading group이 소비한 문자 바로 뒤부터 다음 검색이 시작되도록 보정
      if (m[1] && m[1].length) DOMAIN_RE.lastIndex = m.index + m[1].length + m[2].length;
      if (d.length > 253) continue;
      // 숫자로만 된 라벨(예: 1.2.3.4.5) 방지
      var labels = d.split(".");
      var lastLabel = labels[labels.length - 1];
      if (!/^[a-z]{2,}$/.test(lastLabel)) continue;
      if (seenDomain[d]) continue;
      seenDomain[d] = true;
      domains.push(d);
    }

    // 해시 (MD5 32 / SHA-1 40 / SHA-256 64)
    HEX_RUN_RE.lastIndex = 0;
    while ((m = HEX_RUN_RE.exec(src)) !== null) {
      var hv = m[0];
      var hidx = m.index;
      var hbefore = hidx > 0 ? src.charAt(hidx - 1) : "";
      var hafter = hidx + hv.length < src.length ? src.charAt(hidx + hv.length) : "";
      if (hbefore && isAlnum(hbefore)) continue;
      if (hafter && isAlnum(hafter)) continue;
      var algo = null;
      if (hv.length === 32) algo = "MD5";
      else if (hv.length === 40) algo = "SHA-1";
      else if (hv.length === 64) algo = "SHA-256";
      if (!algo) continue;
      var low = hv.toLowerCase();
      if (seenHash[low]) continue;
      seenHash[low] = true;
      hashes.push({ value: low, type: algo });
    }

    return {
      ips: ips,
      domains: domains,
      urls: urls,
      hashes: hashes,
      excludedIps: excludedIps,
      counts: {
        ip: ips.length,
        ipPublic: ipPublic,
        ipPrivate: ipPrivate,
        ipExcluded: excludedIps.length,
        domain: domains.length,
        url: urls.length,
        hash: hashes.length
      }
    };
  }

  function extractIOCs(text, opts) {
    opts = opts || {};
    var src = String(text == null ? "" : text);
    if (opts.defang !== false) src = normalizeDefang(src);
    return extractIocsFromNormalized(src, !!opts.excludePrivate);
  }

  /* =========================================================
     4. 인코딩(UTF-8 / Base64 / URL) · JWT · 해시
     ========================================================= */
  function utf8Encode(str) {
    var s = String(str == null ? "" : str);
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code >= 0xD800 && code <= 0xDBFF) {
        if (i + 1 < s.length) {
          var next = s.charCodeAt(i + 1);
          if (next >= 0xDC00 && next <= 0xDFFF) {
            code = 0x10000 + ((code - 0xD800) << 10) + (next - 0xDC00);
            i++;
          } else {
            code = 0xFFFD;
          }
        } else {
          code = 0xFFFD;
        }
      } else if (code >= 0xDC00 && code <= 0xDFFF) {
        code = 0xFFFD;
      }
      if (code < 0x80) out.push(code);
      else if (code < 0x800) out.push(0xC0 | (code >> 6), 0x80 | (code & 0x3F));
      else if (code < 0x10000) out.push(0xE0 | (code >> 12), 0x80 | ((code >> 6) & 0x3F), 0x80 | (code & 0x3F));
      else out.push(0xF0 | (code >> 18), 0x80 | ((code >> 12) & 0x3F), 0x80 | ((code >> 6) & 0x3F), 0x80 | (code & 0x3F));
    }
    return out;
  }

  function utf8Decode(bytes) {
    var out = "";
    var i = 0;
    var n = bytes.length;
    while (i < n) {
      var b = bytes[i++];
      var code;
      if (b < 0x80) {
        code = b;
      } else if (b >= 0xC2 && b <= 0xDF) {
        if (i >= n || (bytes[i] & 0xC0) !== 0x80) { code = 0xFFFD; }
        else { code = ((b & 0x1F) << 6) | (bytes[i++] & 0x3F); }
      } else if (b >= 0xE0 && b <= 0xEF) {
        if (i + 1 >= n || (bytes[i] & 0xC0) !== 0x80 || (bytes[i + 1] & 0xC0) !== 0x80) { code = 0xFFFD; }
        else {
          code = ((b & 0x0F) << 12) | ((bytes[i] & 0x3F) << 6) | (bytes[i + 1] & 0x3F);
          i += 2;
          if (code < 0x800 || (code >= 0xD800 && code <= 0xDFFF)) code = 0xFFFD;
        }
      } else if (b >= 0xF0 && b <= 0xF4) {
        if (i + 2 >= n || (bytes[i] & 0xC0) !== 0x80 || (bytes[i + 1] & 0xC0) !== 0x80 || (bytes[i + 2] & 0xC0) !== 0x80) { code = 0xFFFD; }
        else {
          code = ((b & 0x07) << 18) | ((bytes[i] & 0x3F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F);
          i += 3;
          if (code < 0x10000 || code > 0x10FFFF) code = 0xFFFD;
        }
      } else {
        code = 0xFFFD;
      }
      if (code <= 0xFFFF) {
        out += String.fromCharCode(code);
      } else {
        code -= 0x10000;
        out += String.fromCharCode(0xD800 + (code >> 10), 0xDC00 + (code & 0x3FF));
      }
    }
    return out;
  }

  var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function base64EncodeBytes(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      var n = (b0 << 16) | (b1 << 8) | b2;
      out += B64_CHARS.charAt((n >> 18) & 63);
      out += B64_CHARS.charAt((n >> 12) & 63);
      out += i + 1 < bytes.length ? B64_CHARS.charAt((n >> 6) & 63) : "=";
      out += i + 2 < bytes.length ? B64_CHARS.charAt(n & 63) : "=";
    }
    return out;
  }

  function base64ToBytes(str) {
    var s = String(str == null ? "" : str).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!s) return [];
    // 끝 패딩 정리 — 문자열 중간에 남은 '=' 는 잘못된 패딩이다
    s = s.replace(/=+$/, "");
    if (s.indexOf("=") !== -1) throw new Error("Base64 패딩 위치가 올바르지 않습니다.");
    if (s.length % 4 === 1) throw new Error("Base64 길이가 올바르지 않습니다. 문자 수를 확인하세요.");
    var pad = (4 - (s.length % 4)) % 4;
    s += new Array(pad + 1).join("=");
    var out = [];
    for (var i = 0; i < s.length; i += 4) {
      var ch2 = s.charAt(i + 2);
      var ch3 = s.charAt(i + 3);
      var c0 = B64_CHARS.indexOf(s.charAt(i));
      var c1 = B64_CHARS.indexOf(s.charAt(i + 1));
      var c2 = ch2 === "=" ? -1 : B64_CHARS.indexOf(ch2);
      var c3 = ch3 === "=" ? -1 : B64_CHARS.indexOf(ch3);
      /* 패딩('=')과 잘못된 문자(indexOf -1)를 구분한다 — YQ!!·YWJ! 같은 입력을 조용히 자르지 않고 오류로 처리 */
      if (c0 < 0 || c1 < 0 || (ch2 !== "=" && c2 < 0) || (ch3 !== "=" && c3 < 0)) {
        throw new Error("Base64 문자열에 알 수 없는 문자가 포함되어 있습니다.");
      }
      if (c2 < 0 && c3 >= 0) throw new Error("Base64 패딩 위치가 올바르지 않습니다.");
      out.push((c0 << 2) | (c1 >> 4));
      if (c2 >= 0) {
        out.push(((c1 & 15) << 4) | (c2 >> 2));
        if (c3 >= 0) out.push(((c2 & 3) << 6) | c3);
      }
    }
    return out;
  }

  function base64Encode(text) {
    return base64EncodeBytes(utf8Encode(text));
  }

  function base64Decode(b64) {
    var s = String(b64 == null ? "" : b64).replace(/\s+/g, "");
    if (!s) return "";
    var bytes = base64ToBytes(s);
    return utf8Decode(bytes);
  }

  function urlEncode(text) {
    return encodeURIComponent(String(text == null ? "" : text));
  }

  function urlDecode(text) {
    var s = String(text == null ? "" : text);
    try {
      return decodeURIComponent(s.replace(/\+/g, "%20"));
    } catch (e) {
      throw new Error("URL 인코딩 문자열이 올바르지 않습니다. % 뒤의 16진수 2자리를 확인하세요.");
    }
  }

  /* ---------- JWT (구조 확인용 · 서명 검증 없음) ---------- */
  function formatKst(epochSec) {
    var d = new Date((Number(epochSec) + 9 * 3600) * 1000);
    return d.getUTCFullYear() + "-" + pad2(d.getUTCMonth() + 1) + "-" + pad2(d.getUTCDate()) + " " +
      pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes()) + ":" + pad2(d.getUTCSeconds()) + " (KST)";
  }

  function formatDuration(totalSec) {
    var s = Math.abs(Math.floor(totalSec));
    var parts = [];
    var days = Math.floor(s / 86400); s -= days * 86400;
    var hours = Math.floor(s / 3600); s -= hours * 3600;
    var mins = Math.floor(s / 60); s -= mins * 60;
    if (days >= 365) {
      var years = Math.floor(days / 365);
      var remDays = days % 365;
      return years + "년" + (remDays ? " " + remDays + "일" : "");
    }
    if (days > 0) parts.push(days + "일");
    if (hours > 0) parts.push(hours + "시간");
    if (mins > 0) parts.push(mins + "분");
    if (parts.length < 2 && s > 0) parts.push(s + "초");
    if (!parts.length) return "0초";
    return parts.join(" ");
  }

  function decodeJwt(token, opts) {
    opts = opts || {};
    var nowSec = opts.nowSec != null ? opts.nowSec : Math.floor(Date.now() / 1000);
    var raw = String(token == null ? "" : token).trim().replace(/^Bearer\s+/i, "");
    if (!raw) return { ok: false, error: "JWT를 입력하세요. header.payload.signature 형식입니다." };
    var parts = raw.split(".");
    if (parts.length === 5) {
      return { ok: false, error: "JWE(암호화 토큰, 5부분)로 보입니다. 이 도구는 서명된 JWT(3부분)의 구조만 디코드합니다." };
    }
    if (parts.length !== 3) {
      return { ok: false, error: "JWT는 점(.)으로 구분된 3부분(header.payload.signature)이어야 합니다. (현재 " + parts.length + "부분)" };
    }
    if (!parts[0] || !parts[1]) return { ok: false, error: "JWT의 header 또는 payload 부분이 비어 있습니다." };
    var header, payload;
    try {
      var headerBytes = base64ToBytes(parts[0]);
      header = JSON.parse(utf8Decode(headerBytes));
    } catch (e) {
      return { ok: false, error: "JWT Header를 디코드할 수 없습니다. Base64URL과 JSON 형식을 확인하세요." };
    }
    try {
      var payloadBytes = base64ToBytes(parts[1]);
      payload = JSON.parse(utf8Decode(payloadBytes));
    } catch (e2) {
      return { ok: false, error: "JWT Payload를 디코드할 수 없습니다. Base64URL과 JSON 형식을 확인하세요." };
    }
    if (!header || typeof header !== "object" || header instanceof Array) {
      return { ok: false, error: "JWT Header가 JSON 객체가 아닙니다." };
    }
    if (!payload || typeof payload !== "object" || payload instanceof Array) {
      return { ok: false, error: "JWT Payload가 JSON 객체가 아닙니다." };
    }

    var warnings = [];
    var alg = header.alg == null ? "" : String(header.alg);
    if (alg.toLowerCase() === "none") {
      warnings.push({ level: "warn", text: "alg=none: 서명이 없는 토큰입니다. 이 토큰을 검증 없이 신뢰하면 안 됩니다." });
    }
    var claims = [];
    var hasExp = Object.prototype.hasOwnProperty.call(payload, "exp");
    var hasNbf = Object.prototype.hasOwnProperty.call(payload, "nbf");
    var hasIat = Object.prototype.hasOwnProperty.call(payload, "iat");

    function claimNum(name) {
      var v = payload[name];
      if (typeof v === "number" && isFinite(v)) return v;
      if (typeof v === "string" && /^\d+$/.test(v)) return parseInt(v, 10);
      return null;
    }

    if (hasExp) {
      var exp = claimNum("exp");
      if (exp === null) {
        claims.push({ name: "exp", raw: String(payload.exp), kst: "-", status: "숫자가 아닌 값", statusClass: "pending", level: "warn" });
        warnings.push({ level: "warn", text: "exp 클레임이 숫자가 아닙니다. 토큰 표준(RFC 7519)과 다른 형식입니다." });
      } else {
        var expired = nowSec >= exp;
        claims.push({
          name: "exp", raw: String(exp), kst: formatKst(exp),
          status: expired ? "만료됨 (경과 " + formatDuration(nowSec - exp) + ")" : "유효 (남음 " + formatDuration(exp - nowSec) + ")",
          statusClass: expired ? "expired" : "ok", level: expired ? "warn" : "ok"
        });
        if (expired) warnings.push({ level: "warn", text: "이 토큰은 만료되었습니다. exp 기준 " + formatKst(exp) + " 이후입니다." });
      }
    }
    if (hasIat) {
      var iat = claimNum("iat");
      if (iat === null) {
        claims.push({ name: "iat", raw: String(payload.iat), kst: "-", status: "숫자가 아닌 값", statusClass: "pending", level: "warn" });
      } else {
        var futureIat = iat > nowSec + 60;
        claims.push({
          name: "iat", raw: String(iat), kst: formatKst(iat),
          status: futureIat ? "발급 시각이 현재보다 미래" : "발급 시각 (경과 " + formatDuration(nowSec - iat) + ")",
          statusClass: futureIat ? "pending" : "ok", level: futureIat ? "warn" : "ok"
        });
        if (futureIat) warnings.push({ level: "warn", text: "iat(발급 시각)가 현재 시각보다 미래입니다. 서버 시간 설정을 확인하세요." });
      }
    }
    if (hasNbf) {
      var nbf = claimNum("nbf");
      if (nbf === null) {
        claims.push({ name: "nbf", raw: String(payload.nbf), kst: "-", status: "숫자가 아닌 값", statusClass: "pending", level: "warn" });
      } else {
        var notYet = nowSec < nbf;
        claims.push({
          name: "nbf", raw: String(nbf), kst: formatKst(nbf),
          status: notYet ? "아직 유효하지 않음 (남음 " + formatDuration(nbf - nowSec) + ")" : "효력 시작됨",
          statusClass: notYet ? "pending" : "ok", level: notYet ? "warn" : "ok"
        });
        if (notYet) warnings.push({ level: "warn", text: "이 토큰은 nbf(유효 시작 시각) 전이라 아직 사용할 수 없습니다." });
      }
    }
    if (!hasExp) {
      warnings.push({ level: "info", text: "exp(만료 시각) 클레임이 없는 토큰입니다." });
    }

    return {
      ok: true,
      header: header,
      payload: payload,
      headerJson: JSON.stringify(header, null, 2),
      payloadJson: JSON.stringify(payload, null, 2),
      claims: claims,
      warnings: warnings,
      alg: alg,
      verified: false
    };
  }

  /* ---------- SHA 해시 (Web Crypto API) ---------- */
  function bytesToHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      hex += h.length === 1 ? "0" + h : h;
    }
    return hex;
  }

  function hashHex(algo, text) {
    return new Promise(function (resolve, reject) {
      if (typeof crypto === "undefined" || !crypto.subtle || typeof crypto.subtle.digest !== "function") {
        reject(new Error("이 브라우저에서는 Web Crypto API를 사용할 수 없습니다. HTTPS 또는 localhost에서 열어 주세요."));
        return;
      }
      var data = new Uint8Array(utf8Encode(text));
      crypto.subtle.digest(algo, data).then(function (buf) {
        resolve(bytesToHex(new Uint8Array(buf)));
      }).catch(function () {
        reject(new Error("해시 계산에 실패했습니다. 알고리즘 이름을 확인하세요."));
      });
    });
  }

  /* =========================================================
     5. 비밀번호 생성기 & 강도 체크
     ========================================================= */
  var PW_SETS = {
    lower: "abcdefghijklmnopqrstuvwxyz",
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    digits: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{}:;,.?~/"
  };
  var PW_AMBIGUOUS = "0Oo1lI|";

  function filterAmbiguous(set) {
    var out = "";
    for (var i = 0; i < set.length; i++) {
      if (PW_AMBIGUOUS.indexOf(set.charAt(i)) === -1) out += set.charAt(i);
    }
    return out;
  }

  function defaultRandomInt(max) {
    if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
      throw new Error("이 브라우저에서는 암호학적 난수(crypto.getRandomValues)를 사용할 수 없습니다.");
    }
    var limit = Math.floor(4294967296 / max) * max;
    var arr = new Uint32Array(1);
    var v;
    do {
      crypto.getRandomValues(arr);
      v = arr[0];
    } while (v >= limit);
    return v % max;
  }

  function gradeFromEntropy(bits) {
    if (!bits || bits < 28) return { level: 1, label: "매우 약함" };
    if (bits < 36) return { level: 2, label: "약함" };
    if (bits < 60) return { level: 3, label: "보통" };
    if (bits < 80) return { level: 4, label: "강함" };
    return { level: 5, label: "매우 강함" };
  }

  function formatCrackTime(seconds) {
    if (!isFinite(seconds)) return "사실상 불가능";
    if (seconds < 1) return "1초 미만";
    if (seconds < 60) return Math.round(seconds) + "초";
    if (seconds < 3600) return Math.round(seconds / 60) + "분";
    if (seconds < 86400) return Math.round(seconds / 3600) + "시간";
    var days = seconds / 86400;
    if (days < 30) return Math.round(days) + "일";
    if (days < 365) return Math.round(days / 30) + "개월";
    var years = days / 365.25;
    if (years < 10000) return Math.round(years).toLocaleString ? Math.round(years).toLocaleString("ko-KR") + "년" : Math.round(years) + "년";
    if (years < 100000000) return (years / 10000).toFixed(1) + "만 년";
    if (years < 1000000000000) return (years / 100000000).toFixed(1) + "억 년";
    return "사실상 불가능 (수조 년 이상)";
  }

  function crackTimeText(bits) {
    if (!bits || bits <= 0) return "";
    // 오프라인 공격 초당 100억 회(1e10) 가정, 평균 시도 2^(bits-1)
    var seconds = Math.pow(2, Math.min(bits - 1, 1024)) / 1e10;
    return formatCrackTime(seconds);
  }

  function generatePassword(opts) {
    opts = opts || {};
    var length = Math.floor(Number(opts.length) || 0);
    if (length < 8) length = 8;
    if (length > 64) length = 64;
    var excludeAmbiguous = !!opts.excludeAmbiguous;
    var rng = opts.rng || defaultRandomInt;
    var sets = [];
    var labels = [];
    if (opts.lower !== false) { sets.push(excludeAmbiguous ? filterAmbiguous(PW_SETS.lower) : PW_SETS.lower); labels.push("소문자"); }
    if (opts.upper !== false) { sets.push(excludeAmbiguous ? filterAmbiguous(PW_SETS.upper) : PW_SETS.upper); labels.push("대문자"); }
    if (opts.digits !== false) { sets.push(excludeAmbiguous ? filterAmbiguous(PW_SETS.digits) : PW_SETS.digits); labels.push("숫자"); }
    if (opts.symbols !== false) { sets.push(excludeAmbiguous ? filterAmbiguous(PW_SETS.symbols) : PW_SETS.symbols); labels.push("특수문자"); }
    sets = sets.filter(function (s) { return s.length > 0; });
    if (!sets.length) {
      return { error: "문자 종류(소문자·대문자·숫자·특수문자) 중 최소 하나를 선택하세요." };
    }
    var combined = sets.join("");
    var chars = [];
    var i;
    // 각 선택된 문자 집합에서 최소 1개씩 보장
    for (i = 0; i < sets.length && i < length; i++) {
      chars.push(sets[i].charAt(rng(sets[i].length)));
    }
    while (chars.length < length) {
      chars.push(combined.charAt(rng(combined.length)));
    }
    // 피셔-예이츠 셔플 (crypto 난수 기반)
    for (i = chars.length - 1; i > 0; i--) {
      var j = rng(i + 1);
      var tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
    }
    var entropy = length * Math.log(combined.length) / Math.LN2;
    var grade = gradeFromEntropy(entropy);
    return {
      password: chars.join(""),
      length: length,
      poolSize: combined.length,
      sets: labels,
      entropy: entropy,
      level: grade.level,
      label: grade.label,
      crackTime: crackTimeText(entropy)
    };
  }

  var COMMON_PATTERNS = [
    "password", "passw0rd", "p@ssword", "qwerty", "asdf", "zxcv", "qwer", "123456", "111111", "000000",
    "admin", "administrator", "welcome", "letmein", "iloveyou", "dragon", "monkey", "abc123", "login",
    "master", "shadow", "sunshine", "football", "superman", "trustno1", "root", "guest", "test", "korea",
    "dkssud", "qkrtkd", "thsvkd", "wjdals", "qlalfqjsgh", "1q2w3e4r", "1qaz2wsx", "q1w2e3r4"
  ];
  var SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx", "qazwsxedc"];

  function hasKeyboardOrCharRun(lower, minRun) {
    var i, k, s;
    for (k = 0; k < SEQUENCES.length; k++) {
      s = SEQUENCES[k];
      for (i = 0; i + minRun <= s.length; i++) {
        var seg = s.slice(i, i + minRun);
        var rev = seg.split("").reverse().join("");
        if (lower.indexOf(seg) !== -1 || lower.indexOf(rev) !== -1) return true;
      }
    }
    // 일반 문자열의 연속된 문자(ascending/descending) 4자 이상
    for (i = 0; i + minRun <= lower.length; i++) {
      var asc = true, desc = true;
      for (k = 1; k < minRun; k++) {
        var d = lower.charCodeAt(i + k) - lower.charCodeAt(i + k - 1);
        if (d !== 1) asc = false;
        if (d !== -1) desc = false;
      }
      if (asc || desc) return true;
    }
    return false;
  }

  function analyzePassword(pw) {
    var s = String(pw == null ? "" : pw);
    if (!s.length) return null;
    var hasLower = /[a-z]/.test(s);
    var hasUpper = /[A-Z]/.test(s);
    var hasDigit = /[0-9]/.test(s);
    var hasSymbol = /[!-\/:-@\[-\u0060\{-~]/.test(s);
    var hasSpace = /\s/.test(s);
    var hasOther = /[^\x20-\x7E]/.test(s);
    var otherSet = {};
    for (var i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) > 126) otherSet[s.charAt(i)] = true;
    }
    var distinctOther = 0;
    for (var key in otherSet) { if (Object.prototype.hasOwnProperty.call(otherSet, key)) distinctOther++; }
    var poolSize = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSymbol ? PW_SETS.symbols.length : 0) +
      (hasSpace ? 1 : 0) + Math.min(distinctOther, 60);
    if (poolSize < 1) poolSize = 1;
    var entropy = s.length * Math.log(poolSize) / Math.LN2;
    var lower = s.toLowerCase();
    var warnings = [];

    // 흔한 패턴
    var foundCommon = null;
    for (var ci = 0; ci < COMMON_PATTERNS.length; ci++) {
      if (lower.indexOf(COMMON_PATTERNS[ci]) !== -1) { foundCommon = COMMON_PATTERNS[ci]; break; }
    }
    // 반복 문자 (3회 이상)
    var repeatMatch = /(.)\1{2,}/.exec(s);
    // 연속 문자·키보드 패턴
    var runFound = hasKeyboardOrCharRun(lower, 4);
    // 연도 패턴
    var yearMatch = /(?:19|20)\d{2}/.exec(s);

    if (s.length < 8) warnings.push({ level: "bad", text: "길이가 8자 미만입니다. 최소 12자 이상을 권장합니다." });
    else if (s.length < 12) warnings.push({ level: "bad", text: "길이가 12자 미만입니다. 12~16자 이상을 권장합니다." });
    var classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
    if (classes <= 1) warnings.push({ level: "bad", text: "한 종류의 문자만 사용했습니다. 대문자·소문자·숫자·특수문자를 섞으세요." });
    if (foundCommon) warnings.push({ level: "bad", text: "흔한 비밀번호·패턴('"+ foundCommon + "')이 포함되어 있습니다." });
    if (repeatMatch) warnings.push({ level: "bad", text: "같은 문자('" + repeatMatch[1] + "')가 3번 이상 반복됩니다." });
    if (runFound) warnings.push({ level: "bad", text: "연속된 문자·숫자 또는 키보드 배열 패턴이 포함되어 있습니다 (예: abcd, 1234, qwerty)." });
    if (yearMatch) warnings.push({ level: "bad", text: "연도로 보이는 숫자('" + yearMatch[0] + "')가 포함되어 있습니다. 생년·설립 연도는 피하세요." });

    var grade = gradeFromEntropy(entropy);
    var capped = false;
    if (foundCommon) { grade = { level: 1, label: "매우 약함" }; capped = true; }
    else if (s.length < 8) { if (grade.level > 2) grade = { level: 2, label: "약함" }; capped = true; }
    else if (runFound || repeatMatch) { if (grade.level > 3) grade = { level: 3, label: "보통" }; capped = true; }
    else if (classes <= 1) { if (grade.level > 4) grade = { level: 4, label: "강함" }; capped = true; }

    return {
      length: s.length,
      hasLower: hasLower,
      hasUpper: hasUpper,
      hasDigit: hasDigit,
      hasSymbol: hasSymbol,
      hasSpace: hasSpace,
      hasOther: hasOther,
      classes: classes,
      poolSize: poolSize,
      entropy: entropy,
      level: grade.level,
      label: grade.label,
      capped: capped,
      warnings: warnings,
      crackTime: crackTimeText(entropy)
    };
  }

  /* =========================================================
     코어 노출 (테스트·재사용용)
     ========================================================= */
  var Core = {
    formatInt: formatInt,
    escapeHtml: escapeHtml,
    parseIPv4: parseIPv4,
    uint32ToIp: uint32ToIp,
    classifyIp: classifyIp,
    ipClass: ipClass,
    parseCidr: parseCidr,
    cidrInfo: cidrInfo,
    PORTS: PORTS,
    RISK_LABEL: RISK_LABEL,
    searchPorts: searchPorts,
    portSearchHint: portSearchHint,
    portSearchSuggestions: portSearchSuggestions,
    PORT_SUGGEST_LIMIT: PORT_SUGGEST_LIMIT,
    normalizePortText: normalizePortText,
    portChosung: portChosung,
    PORT_SYNONYMS: PORT_SYNONYMS,
    extractIOCs: extractIOCs,
    normalizeDefang: normalizeDefang,
    utf8Encode: utf8Encode,
    utf8Decode: utf8Decode,
    base64Encode: base64Encode,
    base64Decode: base64Decode,
    urlEncode: urlEncode,
    urlDecode: urlDecode,
    formatKst: formatKst,
    formatDuration: formatDuration,
    decodeJwt: decodeJwt,
    bytesToHex: bytesToHex,
    bytesToHexHex: bytesToHex,
    hashHex: hashHex,
    PW_SETS: PW_SETS,
    PW_AMBIGUOUS: PW_AMBIGUOUS,
    gradeFromEntropy: gradeFromEntropy,
    formatCrackTime: formatCrackTime,
    crackTimeText: crackTimeText,
    generatePassword: generatePassword,
    analyzePassword: analyzePassword
  };
  root.SecToolkitCore = Core;
  if (typeof module !== "undefined" && module.exports) module.exports = Core;

  /* =========================================================
     UI (브라우저에서만 실행)
     ========================================================= */
  if (typeof document === "undefined") return;

  function byId(id) { return document.getElementById(id); }
  function qsa(sel, rootEl) { return Array.prototype.slice.call((rootEl || document).querySelectorAll(sel)); }
  function on(el, evt, fn) { if (el) el.addEventListener(evt, fn); }
  function setText(id, text) {
    var el = typeof id === "string" ? byId(id) : id;
    if (el) el.textContent = text;
  }
  function toggleClass(el, cls, force) {
    if (!el) return;
    if (force) el.classList.add(cls); else el.classList.remove(cls);
  }

  var toastTimer = null;
  function showToast(msg) {
    var t = byId("toast");
    if (!t) return;
    t.textContent = msg;
    t.classList.add("is-visible");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove("is-visible"); }, 1800);
  }

  /* ---------- 테마 (헤더·≡ 시트의 .theme-toggle 버튼 공통) ---------- */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    var dark = theme === "dark";
    qsa(".theme-toggle").forEach(function (btn) {
      btn.setAttribute("aria-label", dark ? "라이트 모드로 전환" : "다크 모드로 전환");
      btn.setAttribute("title", dark ? "라이트 모드로 전환" : "다크 모드로 전환");
      var label = btn.querySelector(".theme-label");
      if (label) label.textContent = dark ? "라이트 모드로 전환" : "다크 모드로 전환";
    });
  }
  function initTheme() {
    var current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    applyTheme(current);
    qsa(".theme-toggle").forEach(function (btn) {
      on(btn, "click", function () {
        var next = current === "dark" ? "light" : "dark";
        current = next;
        applyTheme(next);
        try { localStorage.setItem("sec-toolkit-theme", next); } catch (e) {}
        showToast(next === "dark" ? "다크 모드로 전환했습니다" : "라이트 모드로 전환했습니다");
      });
    });
  }

  function markCurrentNav() {
    var path = location.pathname.split("/").pop() || "index.html";
    qsa(".site-nav a").forEach(function (a) {
      var href = (a.getAttribute("href") || "").split("#")[0].split("/").pop();
      if (href === path && path !== "index.html") a.setAttribute("aria-current", "page");
    });
  }

  /* ---------- 복사 유틸 ---------- */
  function legacyCopy(text) {
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        ta.style.top = "0";
        document.body.appendChild(ta);
        ta.select();
        ta.setSelectionRange(0, ta.value.length);
        var ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) resolve(); else reject(new Error("copy failed"));
      } catch (e) { reject(e); }
    });
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { return legacyCopy(text); });
    }
    return legacyCopy(text);
  }

  function readTargetValue(el) {
    if (!el) return "";
    var tag = el.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return el.value || "";
    return el.textContent || "";
  }

  function flashCopied(btn) {
    if (!btn) return;
    var orig = btn.getAttribute("data-orig-html");
    if (orig === null) {
      btn.setAttribute("data-orig-html", btn.innerHTML);
      btn.classList.add("is-copied");
      btn.innerHTML = "✓ 복사됨";
      setTimeout(function () {
        btn.innerHTML = orig;
        btn.classList.remove("is-copied");
        btn.removeAttribute("data-orig-html");
      }, 1300);
    }
  }

  function initCopyButtons() {
    document.addEventListener("click", function (e) {
      var t = e.target;
      var btn = null;
      while (t && t !== document) {
        if (t.getAttribute && (t.getAttribute("data-copy-target") || t.getAttribute("data-copy-text") !== null || t.getAttribute("data-copy-list"))) {
          btn = t; break;
        }
        t = t.parentNode;
      }
      if (!btn) return;
      // data-copy-list 는 IOC 렌더러가 별도 처리
      if (btn.getAttribute("data-copy-list")) return;
      var text;
      if (btn.getAttribute("data-copy-text") !== null) {
        text = btn.getAttribute("data-copy-text");
      } else {
        var targetId = btn.getAttribute("data-copy-target");
        text = readTargetValue(byId(targetId));
      }
      if (!text) { showToast("복사할 내용이 없습니다"); return; }
      copyText(text).then(function () {
        flashCopied(btn);
        showToast("클립보드에 복사했습니다");
      }).catch(function () {
        showToast("복사에 실패했습니다. 직접 선택해 복사해 주세요.");
      });
    });
  }

  /* ---------- 탭 전환 ---------- */
  var TOOL_NAMES = ["cidr", "ports", "ioc", "codec", "password"];

  function activateTool(name, opts) {
    opts = opts || {};
    if (TOOL_NAMES.indexOf(name) === -1) return false;
    var tabs = qsa(".tool-tab");
    if (!tabs.length) return false;
    tabs.forEach(function (tab) {
      var onTab = tab.getAttribute("data-tool") === name;
      tab.setAttribute("aria-selected", onTab ? "true" : "false");
      tab.tabIndex = onTab ? 0 : -1;
      var panel = byId("panel-" + tab.getAttribute("data-tool"));
      if (panel) {
        if (onTab) panel.removeAttribute("hidden");
        else panel.setAttribute("hidden", "");
      }
    });
    if (opts.focus) {
      var active = byId("tab-" + name);
      if (active) active.focus();
    }
    var activeTab = byId("tab-" + name);
    var tabNav = document.querySelector(".tool-tabs");
    if (activeTab && tabNav && tabNav.scrollWidth > tabNav.clientWidth + 4) {
      // 모바일 가로 스크롤 탭: 선택한 탭이 힌트 페이드까지 피해 온전히 보이도록 가로 위치만 맞춘다(세로 스크롤 없음)
      var navRect = tabNav.getBoundingClientRect();
      var tabRect = activeTab.getBoundingClientRect();
      if (tabRect.left < navRect.left) tabNav.scrollLeft -= (navRect.left - tabRect.left) + 8;
      else if (tabRect.right > navRect.right - 36) tabNav.scrollLeft += (tabRect.right - navRect.right) + 44;
    }
    if (opts.scroll) {
      var anchor = document.querySelector(".tool-nav-section");
      if (anchor) {
        if (anchor.scrollIntoView) anchor.scrollIntoView({ behavior: opts.smooth ? "smooth" : "auto", block: "start" });
      }
    }
    return true;
  }

  function toolFromHash() {
    var h = (location.hash || "").replace(/^#/, "").toLowerCase();
    return TOOL_NAMES.indexOf(h) !== -1 ? h : null;
  }

  function initTabScrollHint() {
    var nav = document.querySelector(".tool-tabs");
    if (!nav) return;
    var wrap = nav.parentElement;
    if (!wrap || (" " + wrap.className + " ").indexOf(" tool-tabs-wrap ") === -1) return;
    function update() {
      var max = nav.scrollWidth - nav.clientWidth;
      var scrollable = max > 4;
      if (scrollable) wrap.classList.add("is-scrollable");
      else wrap.classList.remove("is-scrollable");
      if (scrollable && nav.scrollLeft >= max - 2) wrap.classList.add("is-end");
      else wrap.classList.remove("is-end");
    }
    on(nav, "scroll", update);
    on(window, "resize", update);
    update();
  }

  function initTabs() {
    var tabs = qsa(".tool-tab");
    if (!tabs.length) return;
    initTabScrollHint();
    tabs.forEach(function (tab) {
      on(tab, "click", function () {
        var name = tab.getAttribute("data-tool");
        activateTool(name, { scroll: false });
        if (history.replaceState) history.replaceState(null, "", "#" + name);
        else location.hash = name;
      });
      on(tab, "keydown", function (e) {
        var idx = TOOL_NAMES.indexOf(tab.getAttribute("data-tool"));
        var next = null;
        if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (idx + 1) % TOOL_NAMES.length;
        else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (idx - 1 + TOOL_NAMES.length) % TOOL_NAMES.length;
        else if (e.key === "Home") next = 0;
        else if (e.key === "End") next = TOOL_NAMES.length - 1;
        if (next !== null) {
          e.preventDefault();
          var name = TOOL_NAMES[next];
          activateTool(name, { scroll: false, focus: true });
          if (history.replaceState) history.replaceState(null, "", "#" + name);
          else location.hash = name;
        }
      });
    });

    // 상단 내비게이션의 해시 링크(같은 페이지일 때)를 탭 전환으로 연결
    qsa(".site-nav a, .related a, .footer-grid a").forEach(function (a) {
      var href = a.getAttribute("href") || "";
      var hashIdx = href.indexOf("#");
      if (hashIdx === -1) return;
      var hash = href.slice(hashIdx + 1).toLowerCase();
      if (TOOL_NAMES.indexOf(hash) === -1) return;
      on(a, "click", function (e) {
        // 다른 페이지(index.html) 링크는 기본 이동을 그대로 둔다
        var base = href.split("#")[0];
        var onIndex = /(^|\/)index\.html$/.test(location.pathname) || location.pathname === "/" || /\/$/.test(location.pathname);
        if (!onIndex) return;
        if (base && base !== "./index.html" && base !== "index.html") return;
        e.preventDefault();
        activateTool(hash, { scroll: true, smooth: true });
        if (history.replaceState) history.replaceState(null, "", "#" + hash);
        else location.hash = hash;
      });
    });

    window.addEventListener("hashchange", function () {
      var h = toolFromHash();
      if (h) activateTool(h, { scroll: true, smooth: false });
    });

    var initial = toolFromHash() || "cidr";
    activateTool(initial, { scroll: false });
    if (toolFromHash()) {
      // 직접 해시 URL로 들어온 경우 도구 영역이 보이도록 스크롤
      setTimeout(function () {
        var anchor = document.querySelector(".tool-nav-section");
        if (anchor && anchor.scrollIntoView) anchor.scrollIntoView({ block: "start" });
      }, 60);
    }
  }

  /* =========================================================
     UI 1. CIDR
     ========================================================= */
  var cidrState = null;

  function renderBinary(container, intVal, prefix) {
    if (!container) return;
    var html = "";
    var bitIndex = 0;
    for (var o = 0; o < 4; o++) {
      html += '<span class="octet-group">';
      for (var b = 7; b >= 0; b--) {
        var val = (intVal >>> (o * 8 + b)) & 1;
        html += '<span class="bit ' + (bitIndex < prefix ? "net" : "host") + '">' + val + '</span>';
        bitIndex++;
      }
      html += '</span>';
    }
    container.innerHTML = html;
  }

  function cidrResultText(info) {
    return [
      "[네트워크·보안 도구] CIDR / 서브넷 계산 결과",
      "입력: " + info.ipText + "/" + info.prefix,
      "네트워크 주소: " + info.network,
      "브로드캐스트 주소: " + info.broadcast,
      "사용 가능 호스트 범위: " + info.rangeText,
      "서브넷 마스크: " + info.mask,
      "와일드카드 마스크: " + info.wildcard,
      "CIDR 표기: " + info.notation,
      "총 IP 수: " + formatInt(info.total) + " (" + info.total + ")",
      "사용 가능 IP 수: " + formatInt(info.usable) + " (" + info.usable + ")",
      "IP 클래스: " + info.ipClass.letter + " (" + info.ipClass.range + ")",
      "주소 구분: " + info.kind.label,
      "호스트 비트: " + info.hostBits,
      "이진수(IP): " + info.ipBits.replace(/(.{8})(?=.)/g, "$1 ")
    ].join("\n");
  }

  function renderCidr() {
    var input = byId("cidr-input");
    if (!input) return;
    var errEl = byId("cidr-error");
    var resEl = byId("cidr-result");
    var emptyEl = byId("cidr-empty");
    if (String(input.value || "").trim() === "") {
      /* 빈 입력: 오류가 아니라 입력 안내를 보여 주고 결과는 숨긴다 */
      cidrState = null;
      errEl.textContent = "";
      resEl.hidden = true;
      if (emptyEl) emptyEl.hidden = false;
      qsa(".preset-btn").forEach(function (b) { toggleClass(b, "is-active", false); });
      document.documentElement.dataset.cidrState = "empty";
      return;
    }
    if (emptyEl) emptyEl.hidden = true;
    var info = cidrInfo(input.value);
    if (!info.ok) {
      cidrState = null;
      errEl.textContent = info.error;
      resEl.hidden = true;
      document.documentElement.dataset.cidrState = "invalid";
      return;
    }
    cidrState = info;
    errEl.textContent = "";
    resEl.hidden = false;
    document.documentElement.dataset.cidrState = "ok";
    setText("cidr-network", info.network);
    setText("cidr-broadcast", info.broadcast);
    setText("cidr-range", info.rangeText);
    setText("cidr-mask", info.mask);
    setText("cidr-wildcard", info.wildcard);
    setText("cidr-notation", info.notation);
    setText("cidr-notation-sub", "호스트 비트 " + info.hostBits + "비트 · 총 " + formatInt(info.total) + "개 주소");
    setText("cidr-total", formatInt(info.total));
    setText("cidr-total-sub", "2^(32 − " + info.prefix + ")");
    setText("cidr-usable", formatInt(info.usable));
    setText("cidr-usable-sub", info.usableNote);
    setText("cidr-class", info.ipClass.letter);
    setText("cidr-class-sub", info.ipClass.range + " · " + info.ipClass.desc);
    setText("cidr-kind", info.kind.label);
    setText("cidr-kind-sub", info.kind.sub);
    setText("cidr-note", info.note);
    renderBinary(byId("cidr-binary-ip"), info.ipInt, info.prefix);
    renderBinary(byId("cidr-binary-mask"), info.maskInt, info.prefix);
    qsa(".preset-btn").forEach(function (b) {
      toggleClass(b, "is-active", Number(b.getAttribute("data-prefix")) === info.prefix);
    });
  }

  function initCidr() {
    var input = byId("cidr-input");
    if (!input) return;
    on(input, "input", renderCidr);
    qsa(".preset-btn").forEach(function (b) {
      on(b, "click", function () {
        var prefix = b.getAttribute("data-prefix");
        var raw = String(input.value || "").trim();
        var ipPart = raw.split("/")[0].trim();
        if (parseIPv4(ipPart) === null) {
          /* IP 없이 프리픽스만 누르면 예시 IP를 임의로 채우지 않고 입력을 안내한다 */
          input.focus();
          showToast("먼저 IP 주소를 입력하면 프리픽스(/" + prefix + ")를 적용합니다");
          return;
        }
        input.value = ipPart + "/" + prefix;
        renderCidr();
      });
    });
    on(byId("cidr-copy-all"), "click", function () {
      if (!cidrState) { showToast("복사할 계산 결과가 없습니다"); return; }
      copyText(cidrResultText(cidrState)).then(function () {
        showToast("계산 결과 전체를 복사했습니다");
      }).catch(function () { showToast("복사에 실패했습니다"); });
    });
    renderCidr();
  }

  /* =========================================================
     UI 2. 포트·방화벽 조회
     ========================================================= */
  var portRisk = "all";

  function portItemHtml(item) {
    return '<article class="port-item risk-' + item.risk + '">' +
      '<div class="port-head">' +
        '<span class="port-num">' + escapeHtml(item.p) + '</span>' +
        '<h3 class="port-title">' + escapeHtml(item.ko) + '<span class="svc">' + escapeHtml(item.svc) + '</span></h3>' +
        '<span class="proto-badge">' + escapeHtml(item.proto) + '</span>' +
        '<span class="badge ' + item.risk + ' risk-badge">' + RISK_LABEL[item.risk] + '</span>' +
      '</div>' +
      '<dl class="port-kv">' +
        '<div class="row"><dt>용도</dt><dd>' + escapeHtml(item.purpose) + '</dd></div>' +
        '<div class="row"><dt>보안 위험</dt><dd>' + escapeHtml(item.danger) + '</dd></div>' +
        '<div class="row policy"><dt>방화벽 정책</dt><dd>' + escapeHtml(item.policy) + '</dd></div>' +
      '</dl>' +
    '</article>';
  }

  function renderPorts() {
    var list = byId("port-list");
    if (!list) return;
    var qInput = byId("port-search");
    var q = qInput ? qInput.value : "";
    var items = searchPorts(q, portRisk);
    var total = PORTS.length;
    list.innerHTML = items.map(portItemHtml).join("");
    var empty = byId("port-empty");
    if (empty) empty.hidden = items.length !== 0;
    var countEl = byId("port-count");
    if (countEl) {
      var hasFilter = q.trim() !== "" || portRisk !== "all";
      countEl.innerHTML = hasFilter
        ? "전체 " + total + "개 중 <strong>" + items.length + "</strong>개 표시"
        : "전체 <strong>" + total + "</strong>개 포트";
    }
    var hintEl = byId("port-search-hint");
    if (hintEl) {
      var notes = q.trim() ? portSearchHint(q) : [];
      hintEl.textContent = notes.join(" / ");
      hintEl.hidden = notes.length === 0;
    }
    qsa(".quick-chips .chip-btn").forEach(function (b) {
      toggleClass(b, "is-active", b.getAttribute("data-quick") === q.trim());
    });
    renderPortSuggest(q);
  }

  // 검색창 바로 아래 추천 검색어 칩. 후보는 내장 목록이지만 textContent 로만 넣는다.
  function renderPortSuggest(query) {
    var box = byId("port-search-suggest");
    if (!box) return;
    while (box.firstChild) box.removeChild(box.firstChild);
    var items = portSearchSuggestions(query, PORT_SUGGEST_LIMIT);
    if (!items.length) {
      box.hidden = true;
      return;
    }
    var search = byId("port-search");
    var label = document.createElement("span");
    label.className = "suggest-label";
    label.textContent = "추천 검색어";
    box.appendChild(label);
    for (var i = 0; i < items.length; i++) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn suggest-chip";
      btn.textContent = items[i];
      (function (word) {
        btn.addEventListener("click", function () {
          if (!search) return;
          search.value = word;
          renderPorts();
          if (search.focus) search.focus();
        });
      })(items[i]);
      box.appendChild(btn);
    }
    box.hidden = false;
  }

  function initPorts() {
    if (!byId("port-list")) return;
    // 카운트
    var counts = { all: PORTS.length, high: 0, medium: 0, normal: 0 };
    PORTS.forEach(function (p) { counts[p.risk]++; });
    setText("port-count-all", String(counts.all));
    setText("port-count-high", String(counts.high));
    setText("port-count-medium", String(counts.medium));
    setText("port-count-normal", String(counts.normal));

    var search = byId("port-search");
    on(search, "input", renderPorts);
    qsa(".port-filters .chip-btn").forEach(function (b) {
      on(b, "click", function () {
        portRisk = b.getAttribute("data-risk") || "all";
        qsa(".port-filters .chip-btn").forEach(function (x) {
          toggleClass(x, "is-active", x === b);
        });
        renderPorts();
      });
    });
    qsa(".quick-chips .chip-btn").forEach(function (b) {
      on(b, "click", function () {
        var kw = b.getAttribute("data-quick") || "";
        if (search.value === kw) { search.value = ""; }
        else { search.value = kw; }
        renderPorts();
        if (search.focus) search.focus();
      });
    });
    renderPorts();
  }

  /* =========================================================
     UI 3. IOC 추출기
     ========================================================= */
  var iocState = null;
  var iocTimer = null;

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

  function iocGroupHtml(key, title, count, itemsHtml) {
    return '<div class="ioc-group" data-group="' + key + '">' +
      '<div class="ioc-group-head">' +
        '<h3>' + title + ' <span class="gcount">' + count + '</span></h3>' +
        '<button class="btn btn-secondary btn-sm" type="button" data-copy-list="' + key + '">📋 전체 복사</button>' +
      '</div>' +
      '<div class="ioc-list">' + itemsHtml + '</div>' +
    '</div>';
  }

  function iocItemHtml(value, badgeHtml, links) {
    var ev = escapeHtml(value);
    var href_ip = encodeURIComponent(value);
    return '<div class="ioc-item">' +
      '<span class="ioc-value">' + ev + '</span>' + (badgeHtml || "") +
      '<span class="ioc-actions">' +
        '<button class="icon-btn" type="button" data-copy-text="' + ev + '" aria-label="값 복사" title="복사">📋</button>' +
        links +
      '</span>' +
    '</div>';
  }

  function renderIoc() {
    var input = byId("ioc-input");
    if (!input) return;
    var res = extractIOCs(input.value, {
      excludePrivate: !!(byId("ioc-public-only") && byId("ioc-public-only").checked),
      defang: !(byId("ioc-defang") && !byId("ioc-defang").checked)
    });
    iocState = res;
    var summary = byId("ioc-summary");
    var results = byId("ioc-results");
    var empty = byId("ioc-empty");

    var totalFound = res.counts.ip + res.counts.domain + res.counts.url + res.counts.hash;
    var summaryHtml = "";
    if (iocState && input.value.trim() !== "") {
      summaryHtml =
        '<span class="summary-chip">IPv4 <strong>' + res.counts.ip + '</strong>' +
          ' <span class="muted">(공인 ' + res.counts.ipPublic + ' · 사설·예약 ' + res.counts.ipPrivate + ')</span></span>' +
        '<span class="summary-chip">도메인 <strong>' + res.counts.domain + '</strong></span>' +
        '<span class="summary-chip">URL <strong>' + res.counts.url + '</strong></span>' +
        '<span class="summary-chip">해시 <strong>' + res.counts.hash + '</strong></span>' +
        (res.counts.ipExcluded > 0 ? '<span class="summary-chip">제외된 IP <strong>' + res.counts.ipExcluded + '</strong></span>' : "");
    }
    summary.innerHTML = summaryHtml;

    if (totalFound === 0) {
      results.innerHTML = "";
      empty.hidden = false;
      if (input.value.trim() !== "") {
        empty.innerHTML = res.counts.ipExcluded > 0
          ? "공인 IP 조건으로 " + res.counts.ipExcluded + "개 IP가 제외되었고, 추출된 항목이 없습니다."
          : "추출된 항목이 없습니다. 지원 항목: IPv4, 도메인, URL, MD5/SHA-1/SHA-256 해시";
      } else {
        empty.innerHTML = "아직 추출된 항목이 없습니다. 위에 로그를 입력하거나 <strong>예시 로그 넣기</strong>를 눌러 보세요.";
      }
      return;
    }
    empty.hidden = true;
    var html = "";

    if (res.ips.length) {
      var ipItems = res.ips.map(function (ip) {
        var badge = '<span class="badge ' + ip.kind.badge + '">' + escapeHtml(ip.kind.short) + '</span>';
        var links =
          '<a class="ext-link" href="https://www.abuseipdb.com/check/' + encodeURIComponent(ip.value) + '" target="_blank" rel="noopener noreferrer">AbuseIPDB ↗</a>' +
          '<a class="ext-link" href="https://www.virustotal.com/gui/ip-address/' + encodeURIComponent(ip.value) + '" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>';
        return iocItemHtml(ip.value, badge, links);
      }).join("");
      html += iocGroupHtml("ip", "IPv4", res.ips.length, ipItems);
    }
    if (res.domains.length) {
      var domainItems = res.domains.map(function (d) {
        var links = '<a class="ext-link" href="https://www.virustotal.com/gui/domain/' + encodeURIComponent(d) + '" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>';
        return iocItemHtml(d, "", links);
      }).join("");
      html += iocGroupHtml("domain", "도메인", res.domains.length, domainItems);
    }
    if (res.urls.length) {
      var urlItems = res.urls.map(function (u) {
        var links = '<a class="ext-link" href="https://www.virustotal.com/gui/search/' + encodeURIComponent(u) + '" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>';
        return iocItemHtml(u, "", links);
      }).join("");
      html += iocGroupHtml("url", "URL", res.urls.length, urlItems);
    }
    if (res.hashes.length) {
      var hashItems = res.hashes.map(function (h) {
        var badge = '<span class="badge type">' + escapeHtml(h.type) + '</span>';
        var vtUrl = h.type === "SHA-256"
          ? "https://www.virustotal.com/gui/file/" + encodeURIComponent(h.value)
          : "https://www.virustotal.com/gui/search/" + encodeURIComponent(h.value);
        var links = '<a class="ext-link" href="' + vtUrl + '" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>';
        return iocItemHtml(h.value, badge, links);
      }).join("");
      html += iocGroupHtml("hash", "해시 (MD5 / SHA-1 / SHA-256)", res.hashes.length, hashItems);
    }

    results.innerHTML = html;

    // 그룹 전체 복사
    qsa("[data-copy-list]", results).forEach(function (btn) {
      on(btn, "click", function () {
        var group = btn.getAttribute("data-copy-list");
        var list = [];
        if (group === "ip") list = res.ips.map(function (x) { return x.value; });
        else if (group === "domain") list = res.domains.slice();
        else if (group === "url") list = res.urls.slice();
        else if (group === "hash") list = res.hashes.map(function (x) { return x.value; });
        if (!list.length) { showToast("복사할 항목이 없습니다"); return; }
        copyText(list.join("\n")).then(function () {
          flashCopied(btn);
          showToast(list.length + "개 항목을 복사했습니다");
        }).catch(function () { showToast("복사에 실패했습니다"); });
      });
    });
  }

  function initIoc() {
    var input = byId("ioc-input");
    if (!input) return;
    on(input, "input", function () {
      if (iocTimer) clearTimeout(iocTimer);
      iocTimer = setTimeout(renderIoc, 120);
    });
    on(byId("ioc-public-only"), "change", renderIoc);
    on(byId("ioc-defang"), "change", renderIoc);
    on(byId("ioc-sample"), "click", function () {
      input.value = SAMPLE_LOG;
      renderIoc();
    });
    on(byId("ioc-clear"), "click", function () {
      input.value = "";
      renderIoc();
      if (input.focus) input.focus();
    });
    renderIoc();
  }

  /* =========================================================
     UI 4. 인코딩·JWT·해시
     ========================================================= */
  function initCodec() {
    // Base64
    on(byId("b64-encode-btn"), "click", function () {
      var plain = byId("b64-plain").value;
      var err = byId("b64-error");
      if (!plain) { err.textContent = "인코딩할 텍스트를 입력하세요."; return; }
      try {
        byId("b64-encoded").value = base64Encode(plain);
        err.textContent = "";
      } catch (e) { err.textContent = e.message || "Base64 인코딩에 실패했습니다."; }
    });
    on(byId("b64-decode-btn"), "click", function () {
      var enc = byId("b64-encoded").value;
      var err = byId("b64-error");
      if (!enc.trim()) { err.textContent = "디코딩할 Base64 문자열을 입력하세요."; return; }
      try {
        var decodedB64 = base64Decode(enc);
        byId("b64-plain").value = decodedB64;
        /* 문자·길이·패딩 오류에는 바이너리 안내 문구를 붙이지 않고, 실제로 UTF-8이 아닌 바이트가 섞였을 때만 알린다 */
        err.textContent = decodedB64.indexOf("\uFFFD") !== -1
          ? "디코딩은 되었지만 UTF-8이 아닌 바이트가 섞여 있어 일부 글자가 깨져 보일 수 있습니다. (바이너리 데이터일 수 있습니다.)"
          : "";
      } catch (e) { err.textContent = e.message || "Base64 디코딩에 실패했습니다."; }
    });

    // URL
    on(byId("url-encode-btn"), "click", function () {
      var plain = byId("url-plain").value;
      var err = byId("url-error");
      if (!plain) { err.textContent = "인코딩할 텍스트를 입력하세요."; return; }
      try {
        byId("url-encoded").value = urlEncode(plain);
        err.textContent = "";
      } catch (e) { err.textContent = "URL 인코딩에 실패했습니다."; }
    });
    on(byId("url-decode-btn"), "click", function () {
      var enc = byId("url-encoded").value;
      var err = byId("url-error");
      if (!enc) { err.textContent = "디코딩할 문자열을 입력하세요."; return; }
      try {
        byId("url-plain").value = urlDecode(enc);
        err.textContent = "";
      } catch (e) { err.textContent = e.message || "URL 디코딩에 실패했습니다."; }
    });

    // JWT
    var jwtInput = byId("jwt-input");
    var jwtTimer = null;
    var SAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJob25nLmdpbGRvbmciLCJuYW1lIjoi7ZmN6ri464-ZIiwicm9sZSI6InNlY3VyaXR5LWFuYWx5c3QiLCJpYXQiOjE3NjY0MjI4MDAsImV4cCI6MTg5MzQ1NjAwMH0.c2lnbmF0dXJlLWV4YW1wbGU";
    function renderJwt() {
      var raw = jwtInput.value.trim();
      var errEl = byId("jwt-error");
      var resEl = byId("jwt-result");
      if (!raw) {
        errEl.textContent = "";
        resEl.hidden = true;
        return;
      }
      var res = decodeJwt(raw);
      if (!res.ok) {
        errEl.textContent = res.error;
        resEl.hidden = true;
        return;
      }
      errEl.textContent = "";
      resEl.hidden = false;
      setText("jwt-header", res.headerJson);
      setText("jwt-payload", res.payloadJson);
      var warnEl = byId("jwt-alg-warning");
      var warnHtml = "";
      res.warnings.forEach(function (w) {
        if (w.level === "warn") {
          warnHtml += '<div class="callout warn"><strong>⚠️ 확인 필요:</strong> ' + escapeHtml(w.text) + '</div>';
        } else if (w.level === "info") {
          warnHtml += '<div class="callout">' + escapeHtml(w.text) + '</div>';
        }
      });
      warnEl.innerHTML = warnHtml;

      var claimsEl = byId("jwt-claims");
      var claimsWrap = byId("jwt-claims-wrap");
      if (!res.claims.length) {
        claimsWrap.hidden = true;
        claimsEl.innerHTML = "";
      } else {
        claimsWrap.hidden = false;
        var rows = res.claims.map(function (c) {
          return '<tr>' +
            '<th>' + escapeHtml(c.name) + '</th>' +
            '<td class="mono">' + escapeHtml(c.raw) + '</td>' +
            '<td>' + escapeHtml(c.kst) + '</td>' +
            '<td><span class="claim-status ' + c.statusClass + '">' + escapeHtml(c.status) + '</span></td>' +
          '</tr>';
        }).join("");
        claimsEl.innerHTML = '<thead><tr><th>클레임</th><th>값(epoch)</th><th>KST 시각</th><th>상태</th></tr></thead><tbody>' + rows + '</tbody>';
      }
    }
    on(jwtInput, "input", function () {
      if (jwtTimer) clearTimeout(jwtTimer);
      jwtTimer = setTimeout(renderJwt, 160);
    });
    on(byId("jwt-sample"), "click", function () {
      jwtInput.value = SAMPLE_JWT;
      renderJwt();
    });

    // 해시
    var hashInput = byId("hash-input");
    var hashAlgo = byId("hash-algo");
    var hashOutput = byId("hash-output");
    var hashError = byId("hash-error");
    var hashTimer = null;
    var hashSeq = 0;
    function renderHash(force) {
      var text = hashInput.value;
      if (!text && !force) {
        hashOutput.textContent = "";
        hashError.textContent = "";
        return;
      }
      if (!text && force) {
        hashOutput.textContent = "";
        hashError.textContent = "해시할 텍스트를 입력하세요.";
        return;
      }
      var algo = hashAlgo.value;
      var seq = ++hashSeq;
      hashError.textContent = "";
      hashHex(algo, text).then(function (hex) {
        if (seq !== hashSeq) return;
        hashOutput.textContent = hex;
      }).catch(function (e) {
        if (seq !== hashSeq) return;
        hashOutput.textContent = "";
        hashError.textContent = e.message || "해시 계산에 실패했습니다.";
      });
    }
    on(hashInput, "input", function () {
      if (hashTimer) clearTimeout(hashTimer);
      hashTimer = setTimeout(function () { renderHash(false); }, 220);
    });
    on(hashAlgo, "change", function () { renderHash(false); });
    on(byId("hash-btn"), "click", function () { renderHash(true); });
  }

  /* =========================================================
     UI 5. 비밀번호 생성기 & 강도 체크
     ========================================================= */
  function setMeter(meterId, level, gradeId, label) {
    var meter = byId(meterId);
    if (meter) meter.setAttribute("data-level", String(level || 0));
    var g = byId(gradeId);
    if (g) {
      g.textContent = label || "—";
      g.className = "pw-grade" + (level ? " g" + level : "");
    }
  }

  function initPassword() {
    var range = byId("pw-length");
    if (!range) return;
    var out = byId("pw-output");
    var err = byId("pw-error");
    var lengthVal = byId("pw-length-val");

    function syncLengthLabel() {
      lengthVal.textContent = range.value + "자";
    }

    function doGenerate() {
      syncLengthLabel();
      var res = generatePassword({
        length: Number(range.value),
        lower: byId("pw-lower").checked,
        upper: byId("pw-upper").checked,
        digits: byId("pw-digits").checked,
        symbols: byId("pw-symbols").checked,
        excludeAmbiguous: byId("pw-no-ambiguous").checked
      });
      if (res.error) {
        err.textContent = res.error;
        out.value = "";
        setMeter("pw-meter", 0, "pw-grade", "—");
        setText("pw-entropy", "0");
        setText("pw-pool", "0");
        setText("pw-crack", "");
        return;
      }
      err.textContent = "";
      out.value = res.password;
      setMeter("pw-meter", res.level, "pw-grade", res.label);
      setText("pw-entropy", res.entropy.toFixed(1));
      setText("pw-pool", String(res.poolSize));
      setText("pw-crack", "오프라인 공격(초당 100억 회) 기준 추정: " + res.crackTime +
        " · 포함 문자: " + res.sets.join(", "));
    }

    on(range, "input", doGenerate);
    ["pw-lower", "pw-upper", "pw-digits", "pw-symbols", "pw-no-ambiguous"].forEach(function (id) {
      on(byId(id), "change", doGenerate);
    });
    on(byId("pw-generate"), "click", doGenerate);
    doGenerate();

    // 강도 체크
    var check = byId("pw-check");
    function renderCheck() {
      var pw = check.value;
      var badges = byId("pw-check-badges");
      var warnings = byId("pw-check-warnings");
      if (!pw) {
        setMeter("pw-check-meter", 0, "pw-check-grade", "—");
        setText("pw-check-entropy", "0");
        setText("pw-check-pool", "0");
        badges.innerHTML = "";
        warnings.innerHTML = "";
        setText("pw-check-crack", "");
        return;
      }
      var res = analyzePassword(pw);
      setMeter("pw-check-meter", res.level, "pw-check-grade", res.label);
      setText("pw-check-entropy", res.entropy.toFixed(1));
      setText("pw-check-pool", String(res.poolSize));
      var badgeDefs = [
        { on: res.length >= 12, ok: "길이 " + res.length + "자", bad: "길이 " + res.length + "자 (부족)" },
        { on: res.hasLower, ok: "소문자", bad: "소문자 없음" },
        { on: res.hasUpper, ok: "대문자", bad: "대문자 없음" },
        { on: res.hasDigit, ok: "숫자", bad: "숫자 없음" },
        { on: res.hasSymbol, ok: "특수문자", bad: "특수문자 없음" }
      ];
      badges.innerHTML = badgeDefs.map(function (b) {
        return '<span class="badge ' + (b.on ? "normal" : "local") + '">' + (b.on ? "✓ " : "· ") + escapeHtml(b.on ? b.ok : b.bad) + '</span>';
      }).join("");
      var warnHtml = "";
      res.warnings.forEach(function (w) {
        warnHtml += '<li>' + escapeHtml(w.text) + '</li>';
      });
      if (!res.warnings.length) {
        warnHtml = '<li class="good">✓ 흔한 패턴·반복·연속 문자가 감지되지 않았습니다.</li>';
      }
      warnings.innerHTML = warnHtml;
      setText("pw-check-crack", "오프라인 공격(초당 100억 회) 기준 추정: " + res.crackTime +
        (res.capped ? " (패턴·길이 감점 반영)" : ""));
    }
    on(check, "input", renderCheck);
    renderCheck();
  }

  function initYear() {
    qsa(".js-year").forEach(function (el) { el.textContent = String(new Date().getFullYear()); });
  }

  function init() {
    initTheme();
    markCurrentNav();
    initYear();
    initTabs();
    initCopyButtons();
    initCidr();
    initPorts();
    initIoc();
    initCodec();
    initPassword();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this));
