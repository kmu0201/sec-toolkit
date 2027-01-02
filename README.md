# 🛡 보안·네트워크 실무 툴킷 (sec-toolkit)

관제·인프라 현장에서 자주 쓰는 계산·조회·변환 도구 5종과 피싱 문자·의심 링크 진단기, 이메일 헤더 분석기, 정규식 테스터·치환기, 파일·텍스트 해시 비교기를 한 사이트에 모은 **무료 정적 웹앱**입니다.
모든 계산과 변환은 방문자의 **브라우저 안에서만** 실행되며, 입력값을 어떤 서버로도 전송하지 않습니다. 빌드 도구·외부 CDN·프레임워크 없이 HTML/CSS/바닐라 JS만으로 동작합니다.

- 배포 주소: `https://networktool.modudot.com/`
- 저장소: `https://github.com/kmu0201/sec-toolkit`
- 최종 검토일: 2027-01-03

---

## ✨ 제공 도구 5종 + 독립 도구 4종 (피싱 진단·이메일 헤더·정규식·해시)

| 도구 | 주요 기능 |
| --- | --- |
| 🧮 **CIDR / 서브넷 계산기** | IP/CIDR 입력 → 네트워크 주소, 브로드캐스트, 사용 가능 호스트 범위, 총·가용 IP 수, 서브넷 마스크, 와일드카드, CIDR 표기, IP 클래스(A~E), 주소 구분(공인·사설·루프백·링크로컬·CGNAT·멀티캐스트·문서용·예약), 32비트 이진수 시각화(네트워크/호스트 비트 색 구분), 프리셋 `/8` `/16` `/24` `/25` `/26` `/27` `/28` `/30` `/32`, 결과 복사. RFC 3021(/31)·단일 호스트(/32) 규칙 반영 |
| 🔌 **포트 번호 & 방화벽 점검 조회** | 주요 포트 **60종** 내장(SSH 22, Telnet 23, SMTP 25, DNS 53, HTTP 80, Kerberos 88, POP3 110, NTP 123, NetBIOS 137-139, IMAP 143, SNMP 161/162, LDAP 389, HTTPS 443, SMB 445, LDAPS 636, MSSQL 1433, Oracle 1521, MySQL 3306, RDP 3389, PostgreSQL 5432, VNC 5900, Redis 6379, WinRM 5985/5986, Elasticsearch 9200, MongoDB 27017, Kubernetes 6443, Docker 2375/2376 등). 포트 번호·서비스명·키워드 검색, 유사어(동의어)·한글 초성 검색(예: 디비, 메일, 파일공유, ㅇㄱ), 띄어쓰기·특수문자 무시, 첫 글자·초성 1자부터 뜨는 추천 검색어 칩(최대 8개, 누르면 바로 필터링), 위험도 필터(전체/고위험/주의/일반), 빠른 검색 칩, 항목별 TCP/UDP·용도·주요 보안 위험·**인하우스 방화벽 권장 정책**(각 100자 이내) |
| 🎯 **관제·로그 IOC 추출기** | 로그/텍스트 붙여 넣기 → IPv4(사설/공인 자동 분류, 공인만 표시 옵션), 도메인, URL, MD5/SHA-1/SHA-256 해시 자동 추출·중복 제거. 디펜그(`hxxp://`, `[.]`) 복원 옵션. 항목별 복사, 그룹 전체 복사, IP별 AbuseIPDB·VirusTotal / 도메인·URL·해시별 VirusTotal **조회 링크**(사용자가 클릭할 때만 열림, 자동 요청 없음) |
| 🔤 **인코딩·디코딩 / JWT / 해시** | UTF-8 안전 Base64 인코딩·디코딩(URL-safe·패딩 없음 인식), URL 인코딩·디코딩(URI 컴포넌트), JWT 디코더(Header/Payload JSON, `exp`·`iat`·`nbf` KST 변환과 상태 표시, `alg=none`·만료 경고, **서명 검증 없음 안내**), SHA-256/SHA-512 해시(Web Crypto API) |
| 🔑 **비밀번호 생성기 & 강도 체크** | 길이 8~64자, 대/소문자·숫자·특수문자·모호 문자(`0Oo1lI|`) 제외 옵션, `crypto.getRandomValues` + 거부 샘플링 기반 생성(각 문자 집합 최소 1개 보장·피셔-예이츠 셔플), 엔트로피(bits)·강도 등급 5단계 시각화·예상 크래킹 시간·복사. 별도 강도 체크 입력창에서 흔한 패턴·반복·연속·연도 패턴 감점 |
| 🛡 **피싱 문자·의심 링크 진단기** (`/phishing-check.html`) | 카톡·문자로 받은 의심 문구·URL을 **서버 전송 없이** 정적 패턴으로 진단. URL 구조(퓨니코드 `xn--`·IP 주소 URL·비표준 포트·과도한 서브도메인·`@` 위장), 단축 URL(`bit.ly`·`tinyurl.com`·`t.co`·`me2.do`·`han.gl`·`vo.la` 등), 검찰·경찰·국세청·과태료·국민건강보험·택배·은행 사칭 키워드 vs 공식 도메인(`.go.kr`·`.gov.kr`·기관·은행 공식 도메인) 불일치, 유사 도메인(typosquatting)·긴급 압박 문구(`계좌 동결`·`출석 요구`·`오늘까지 미납`·`원격 앱 설치`·`apk`), 전화번호·계좌 패턴 하이라이트 → **위험 점수(0~100)·신호등(🟢/🟡/🔴)·탐지 사유·행동 가이드(112/118/1332)·진단 요약 복사**. 샘플 3종(정상 택배 안내·검찰/과태료 사칭·유사 은행 도메인 피싱). 링크 실제 접속 없음·정적 패턴 기반 참고 판정 명시 |
| 📧 **이메일 헤더 분석기** (`/email-header.html`) | 메일 원문 헤더(.eml 파일 또는 붙여넣기) → **SPF·DKIM·DMARC 판정 배지**(Authentication-Results·Received-SPF 기반, 판정 없으면 "판정 정보 없음"으로 표시·추측 금지), Received 홉 경로 타임라인·홉 간 지연 시간(총 지연·시간 역전 탐지), 발신 IP, From·Reply-To·Return-Path 도메인 불일치, 표시 이름 위장, From 중복, DKIM 서명 도메인 불일치 → 위험 포인트 신호등(🟢/🟡/🔴)·요약 복사·파싱된 헤더 전체 보기. MIME 인코딩 제목 디코딩. 100% 로컬 처리·DNS 조회 없음 |
| 🧩 **정규식(Regex) 테스터·치환기** (`/regex.html`) | 패턴·플래그(g/i/m/s)·테스트 문자열 실시간 실행 → 일치 하이라이트, 캡처 그룹(번호·이름) 표, 치환 결과 미리보기($1·$&·$$), 일치 개수, 실무 프리셋 5종(IPv4·이메일·URL·날짜·전화 — 패턴+예시+치환값 자동 입력). **ReDoS 가드**: 패턴 300자·문자열 20,000자·일치 1,000건 제한, 별도 워커 스레드에서 실행해 **0.4초 초과 시 자동 중단**, 중첩 수량자 경고 |
| #️⃣ **파일·텍스트 해시 & 무결성 비교기** (`/hash.html`) | 텍스트(UTF-8) 또는 파일 드래그&드롭·선택(최대 100MB) → **SHA-256·SHA-512·SHA-1**(Web Crypto API) + **MD5**(순수 JS 구현) 동시 계산·복사. 기대 해시값을 붙여넣으면 길이로 알고리즘 자동 판별(32/40/64/128자)하고 대소문자·공백·접두어 무시해 **✅ 일치 / ❌ 불일치** 신호등 판정·기대값·계산값 대조. 100% 기기 내 처리·파일 업로드 없음 |

부가 기능: 라이트/다크 테마(시스템 설정 자동 + 수동 전환, `localStorage` 기억), 모바일 반응형(하단 도구 탭 가로 스와이프), 키보드 접근성(탭 방향키 전환, 스킵 링크, ARIA), 토스트 알림, 예시 데이터 버튼, SEO·AdSense 대비 페이지.

---

## 📁 파일 구조

```
sec-toolkit/
├── index.html            # 도구 5종 + 활용 가이드 + FAQ (탭형 SPA)
├── phishing-check.html   # 피싱 문자·의심 링크 즉시 진단기 (가이드·FAQ 포함)
├── phishing.js           # 피싱 진단 코어 + UI (외부 요청·링크 이동 없음)
├── email-header.html     # 이메일 헤더 분석기 (가이드·FAQ 포함)
├── email-header.js       # 이메일 헤더 파싱·SPF/DKIM/DMARC·Received 홉 분석 코어 + UI
├── regex.html            # 정규식 테스터·치환기 (가이드·FAQ 포함)
├── regex-core.js · regex-worker.js · regex-tool.js   # 정규식 코어·실행 워커(0.4초 제한)·UI
├── hash.html             # 파일·텍스트 해시 & 무결성 비교기 (가이드·FAQ 포함)
├── hash-tool.js          # MD5 순수 JS + Web Crypto 해시 + 비교 판정 코어·UI
├── about.html            # 사이트 소개·설계 원칙·문의
├── privacy.html          # 개인정보처리방침 (AdSense 심사 대비)
├── terms.html            # 이용약관 및 면책 고지
├── 404.html              # GitHub Pages 404 페이지
├── style.css             # 라이트/다크 테마, 반응형 스타일
├── app.js                # 코어 로직 + UI (외부 의존성 없음, ES5 구문)
├── favicon.svg           # 방패 로고 아이콘
├── sw.js / pwa.js                   오프라인 캐시 서비스 워커·등록 스크립트 (앱 설치는 모두닷 통합 앱)
├── icon-192.png · icon-512.png · icon-maskable-*.png · apple-touch-icon.png    홈 화면 앱 아이콘
├── robots.txt            # 크롤링 허용 + 사이트맵 주소
├── sitemap.xml           # 페이지 사이트맵
├── ads.txt               # AdSense ads.txt 자리(게시자 ID 입력 필요)
├── _config.yml           # GitHub Pages Jekyll exclude — tests/·README.md 등 개발 파일 미배포
├── README.md
└── tests/
    ├── core-tests.js     # 코어 단위 테스트 68건 (CIDR·포트·IOC·인코딩·JWT·비밀번호)
    ├── phishing-tests.js  # 피싱 진단 코어 단위 테스트 14건
    ├── run-tests.py      # Node 없이 QuickJS + esprima로 구문 검증·단위 테스트 실행(app.js·phishing.js)
    ├── check-site.py     # 링크·앵커·메타·JSON-LD·사이트맵·외부 전송 코드 부재 전수 검사
    └── browser-check.py  # Playwright 헤드리스 브라우저로 탭·상호작용·모바일·콘솔 오류 검증(개발용)
```

---

## 🚀 GitHub Pages 배포 방법

### 1) 이 폴더를 저장소에 올리기

```bash
cd sec-toolkit
git init -b main
git add .
git commit -m "feat: 보안·네트워크 실무 툴킷 v1.0"
git remote add origin https://github.com/kmu0201/sec-toolkit.git
git push -u origin main
```

이미 `origin`이 있다면 `git push -u origin main`만 실행하면 됩니다.

### 2) GitHub Pages 켜기 (저장소 관리자만 가능)

1. GitHub 저장소 `kmu0201/sec-toolkit` → **Settings**
2. 왼쪽 메뉴 **Pages**
3. **Build and deployment → Source**를 `Deploy from a branch`로 선택
4. **Branch**를 `main`, 폴더를 `/ (root)`로 선택하고 **Save**
5. 1~2분 뒤 `https://networktool.modudot.com/` 에서 확인

> GitHub App 토큰에는 저장소 생성·Pages 활성화 권한이 없어(`403 Resource not accessible by integration`), 저장소 만들기와 Pages 켜기는 저장소 소유자가 직접 해야 합니다.

### 3) 로컬에서 확인하기

```bash
# 정적 서버로 열기 (Web Crypto API는 localhost/HTTPS에서만 동작)
python3 -m http.server 8000
# → http://localhost:8000/
```

`file://`로 직접 열면 보안 컨텍스트가 아니어서 **SHA-256/SHA-512 해시** 기능만 동작하지 않습니다(Web Crypto 제한). 나머지 도구는 `file://`에서도 동작합니다.

---

## 🌐 커스텀 도메인 연결 방법

현재 배포 주소는 커스텀 도메인 `https://networktool.modudot.com/`입니다(저장소 루트 `CNAME` + Cloudflare DNS CNAME `networktool` → `kmu0201.github.io`, DNS only). 다른 도메인으로 옮길 때의 절차:

### 1) DNS 설정

| 유형 | 이름 | 값 |
| --- | --- | --- |
| A | `@` (apex 도메인) | `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153` |
| CNAME | `www` | `kmu0201.github.io` |

서브도메인(예: `sectoolkit.example.com`)을 쓸 때는 해당 이름에 `CNAME` → `kmu0201.github.io` 하나만 두면 됩니다.

### 2) 저장소 설정

**Settings → Pages → Custom domain**에 도메인을 입력하고 **Save** → DNS 확인 후 **Enforce HTTPS** 체크.

### 3) BASE_URL 일괄 치환

이 프로젝트는 주소를 `https://networktool.modudot.com/`로 가정합니다. 아래 파일에서 검색·치환이 필요합니다. 각 파일에 `[BASE_URL]` 주석을 달아 두었습니다.

| 파일 | 바꿀 내용 |
| --- | --- |
| `index.html` | `<link rel="canonical">`, `og:url`, JSON-LD의 `url`·`@id`·`itemListElement` |
| `about.html` · `privacy.html` · `terms.html` | `<link rel="canonical">`, `og:url` |
| `sitemap.xml` | 모든 `<loc>` 주소 |
| `robots.txt` | `Sitemap:` 주소 |

```bash
# 예시: 새 도메인이 https://sectoolkit.example.com/ 일 때
grep -rl "https://networktool.modudot.com/" . --exclude-dir=.git --exclude=README.md \
  | xargs sed -i 's#https://networktool.modudot.com/#https://sectoolkit.example.com/#g'
```

치환 후 `python3 tests/check-site.py`의 `BASE` 값도 새 도메인으로 바꿔 다시 검사하세요.

---

## 💰 Google AdSense · SEO 체크리스트

### 이미 준비된 것

- 한국어 `title`/`meta description`/`keywords`, Open Graph, `twitter:card`, `canonical`
- `index.html`의 JSON-LD(`WebApplication`, `WebSite`) — 무료(`price: 0`) 명시
- `robots.txt`, `sitemap.xml`(about/privacy/terms 포함)
- `ads.txt` 자리, `_config.yml`(GitHub Pages Jekyll exclude: tests/·README.md 미배포)
- AdSense 슬롯 자리(빈 `div.ad-slot` + 주석): `index-top`, `index-middle`, `about-top`
- 정책 페이지 3종(소개·개인정보처리방침·이용약관)과 FAQ·활용 가이드 본문
- **외부로 자동 전송하는 코드 없음** (`fetch`/`XMLHttpRequest`/`sendBeacon`/`WebSocket` 미사용 — `tests/check-site.py`가 검사)

### 신청 전에 직접 할 일

1. **Google Search Console**에서 `https://networktool.modudot.com/` 속성을 추가하고 `index.html`의 주석 처리된 `google-site-verification` 메타 태그에 발급 값을 넣습니다. 또는 `sitemap.xml` 주소를 제출합니다.
2. **AdSense 사이트 추가**에서 `networktool.modudot.com`을 등록합니다.
3. 승인 후 `index.html` 상단의 AdSense 스크립트 주석을 해제하고 `ca-pub-XXXXXXXXXXXXXXXX`을 실제 게시자 ID로 바꿉니다.
4. `ads.txt`의 주석 처리된 줄을 게시자 ID로 채워 활성화합니다.
5. 광고를 넣을 `div.ad-slot` 안에 `<ins class="adsbygoogle">` 코드를 넣거나, 자동 광고를 켭니다. (스타일상 빈 슬롯은 화면에 보이지 않습니다.)

### 검색 유입을 늘리려면

- FAQ와 활용 가이드 문단이 실제 검색어("CIDR 계산기", "포트 번호 조회", "IOC 추출", "JWT 디코더", "SHA-256 해시", "비밀번호 생성기")를 담고 있습니다. 도구를 더 추가하면 상단 도구 카드와 `sitemap.xml`의 `lastmod`도 함께 갱신하세요.
- 성능: 외부 요청이 0건이라 첫 로딩이 빠릅니다. `style.css`와 `app.js`에 `defer`/캐시 헤더는 GitHub Pages 기본값을 따릅니다.

---

## 🔒 프라이버시·보안 설계

- **로컬 처리:** 모든 연산은 `app.js`의 순수 함수로 이뤄지며 네트워크 요청을 보내지 않습니다.
- **저장 최소화:** `localStorage`에는 테마 값(`sec-toolkit-theme`) 하나만 저장합니다. 로그·JWT·비밀번호·해시 입력은 저장하지 않습니다.
- **자동 외부 요청 없음:** AbuseIPDB·VirusTotal 링크는 `<a target="_blank" rel="noopener noreferrer">`로 생성되는 일반 링크이며, 클릭 전까지 아무 요청도 일어나지 않습니다.
- **XSS 방지:** 추출된 IOC 등 사용자 입력에서 파생된 값은 모두 `escapeHtml`을 거쳐 렌더링하고, 링크의 경로 값은 `encodeURIComponent`로 인코딩합니다.
- **암호학적 난수:** 비밀번호는 `crypto.getRandomValues` + 거부 샘플링(모듈로 편향 제거)으로 생성합니다.
- **해시 검증:** SHA-256/SHA-512는 브라우저 내장 Web Crypto API를 사용합니다.
- **한계:** JWT는 서명 검증을 하지 않으며 구조 확인용입니다. 포트 정책은 일반 권장안으로 법적 효력이 없습니다(`terms.html` 참고).

---

## 🧪 검증 · 테스트

Node.js가 없어도 QuickJS(Python)와 esprima로 구문 검증과 단위 테스트를 실행할 수 있습니다.

```bash
cd sec-toolkit

# 1) 구문 검증 + 코어 단위 테스트 (82건 = app.js 68 + phishing.js 14)
python3 tests/run-tests.py
# Node.js가 있는 환경이라면:
#   node tests/core-tests.js && node tests/phishing-tests.js

# 2) 사이트 전수 검사 (링크·앵커·메타·JSON-LD·사이트맵·외부 전송 코드 부재)
python3 tests/check-site.py

# 3) (선택) 실제 브라우저 검증 — Playwright 헤드리스 Chromium 필요
python3 -m http.server 8765 --bind 127.0.0.1 &
PLAYWRIGHT_BROWSERS_PATH=~/.cache/ms-playwright python3 tests/browser-check.py
kill %1
```

### 단위 테스트 커버리지 (82건)

- **CIDR:** /24, /8, /12 경계, /30 문서용, /32, /31(RFC 3021), /0, 프리픽스 생략, 공백 입력, 잘못된 입력 9종, IP 분류 16종, 32비트 이진수
- **포트:** 60종 개수·필수 포트 포함, 모든 항목 용도·위험·정책 100자 이내, 번호/범위/서비스명/한글 키워드 검색, 유사어·초성·띄어쓰기 무시 검색, 추천 검색어(완성형·초성·영문·숫자 1자, 최대 8개, 숨김 조건, 추천어 결과 존재), 위험도 필터 조합
- **IOC:** 샘플 로그에서 IP(공인·사설 분류)·도메인·URL·해시 추출 및 중복 제거, 공인 IP만 옵션, 디펜그 복원 온/오프, 잘못된 IPv4·경계 문자·해시 경계, URL 끝 문장부호 정리, 빈 입력
- **인코딩:** UTF-8 한글·이모지, Base64 왕복·URL-safe·패딩 없음·오류, URL 인코딩/디코딩·오류
- **JWT:** 헤더/페이로드·KST 시각(`exp`/`iat`/`nbf`), 만료 판별, Bearer 접두사, `alg=none` 경고, 잘못된 토큰 오류(JWE·배열 헤더·비 JSON 등)
- **비밀번호:** 생성 옵션·길이 보정(8~64)·문자 집합·모호 문자 제외·엔트로피·등급, 흔한 패턴/연속/반복/연도 감점, 강한 비밀번호 무경고, 크래킹 시간 표기
- **피싱 진단:** 샘플 3종(정상 택배 안내 🟢·검찰/과태료 사칭 🔴·유사 은행 도메인 피싱 🔴), URL 구조 신호(퓨니코드·IP·비표준 포트·과도한 서브도메인·`@` 트릭), 단축 URL 12종 계열, 사칭 키워드 vs 공식 도메인 불일치 11개 기관·은행과 공식 도메인 오탐 방지, 긴급 압박·apk·원격 앱 설치 문구, 유사 도메인 탐지와 공식 도메인 제외, 전화번호·계좌 하이라이트, 디펜그 복원, 신호등 경계(19/20/59/60), 점수 상한 100·요약 형식, 이메일·버전 문자열 오추출 방지

---

## 🧭 브라우저 지원

- 최신 Chrome / Edge / Firefox / Safari 및 모바일 브라우저
- 사용 API: `crypto.getRandomValues`, `crypto.subtle.digest`, `localStorage`, `classList`, `querySelectorAll`
- SHA 해시는 HTTPS 또는 `localhost`에서만 동작합니다(Web Crypto 보안 컨텍스트 제한).
- ES5 구문(`var`, `function`)으로 작성해 구형 브라우저에서도 파싱 오류가 없습니다.

---

## 📝 포트 데이터 기준

- **고위험:** 인터넷 노출 시 자격 증명 탈취·원격 실행·데이터 유출로 이어지기 쉬운 포트(SSH·Telnet·SMB·RDP·DB·Redis·Elasticsearch 등)
- **주의:** 평문 전송·증폭/반사·정보 노출 위험이 있는 포트(DNS·SMTP·SNMP Trap·NTP·Syslog 등)
- **일반:** 표준적으로 널리 쓰여 최소 허용만으로 관리하는 포트(HTTPS·DHCP·LDAPS·IMAPS 등)

정책 문구는 **기본 차단(Default Deny) 후 최소 허용**을 전제로 한 일반 권장안입니다. 사내 망분리·결재 규정, 자산 중요도, 벤더 문서에 맞춰 조정해 사용하세요.

---

## 📄 라이선스 및 문의

- 개인·사내 업무용으로 자유롭게 사용할 수 있습니다. 사이트 전체를 복제해 유료 서비스로 재배포하는 행위는 허용하지 않습니다.
- 문의·오류 제보: GitHub Issues (`https://github.com/kmu0201/sec-toolkit/issues`)
- 제작: `@kmu0201`
