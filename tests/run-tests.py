#!/usr/bin/env python3
"""Node.js 없이 QuickJS로 app.js·phishing.js·신규 3종 코어와 단위 테스트를 실행하는 검증 스크립트."""
import json
import pathlib
import re
import sys

import esprima
import quickjs

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app.js"
PHISHING = ROOT / "phishing.js"
TESTS = ROOT / "tests" / "core-tests.js"
PHISHING_TESTS = ROOT / "tests" / "phishing-tests.js"

EMAIL = ROOT / "email-header.js"
EMAIL_TESTS = ROOT / "tests" / "email-header-tests.js"
REGEX_CORE = ROOT / "regex-core.js"
REGEX_WORKER = ROOT / "regex-worker.js"
REGEX_TOOL = ROOT / "regex-tool.js"
REGEX_TESTS = ROOT / "tests" / "regex-tool-tests.js"
HASH = ROOT / "hash-tool.js"
HASH_TESTS = ROOT / "tests" / "hash-tool-tests.js"

# 1) 구문 검증 (esprima 파싱)
for path in (APP, PHISHING, TESTS, PHISHING_TESTS, EMAIL, EMAIL_TESTS, REGEX_CORE, REGEX_WORKER, REGEX_TOOL,
             REGEX_TESTS, HASH, HASH_TESTS):
    source = path.read_text(encoding="utf-8")
    try:
        esprima.parseScript(source, {"tolerant": False})
        print(f"구문 검증({path.relative_to(ROOT)}, esprima): OK")
    except Exception as exc:  # noqa: BLE001
        print(f"구문 검증 실패({path.relative_to(ROOT)}):", exc)
        sys.exit(1)

# 2) QuickJS 실행 (DOM 없이 코어만 동작해야 함)
ctx = quickjs.Context()
ctx.eval(APP.read_text(encoding="utf-8"))
ctx.eval(TESTS.read_text(encoding="utf-8"))
raw = ctx.eval("JSON.stringify(__runSecToolkitTests(SecToolkitCore))")
result = json.loads(raw)

print(f"단위 테스트(app.js): 통과 {result['passed']}건 / 전체 {result['total']}건 (실패 {result['failed']}건)")
for failure in result["failures"]:
    print("  ✗", failure)

# 3) DOM 없이 app.js가 로드될 때 코어가 노출되는지 확인
core_check = ctx.eval("typeof SecToolkitCore.cidrInfo === 'function' && typeof SecToolkitCore.searchPorts === 'function'")
print("코어 노출 확인(app.js):", "OK" if core_check else "FAIL")

# 4) phishing.js 코어 테스트
ctx.eval(PHISHING.read_text(encoding="utf-8"))
ctx.eval(PHISHING_TESTS.read_text(encoding="utf-8"))
ph_raw = ctx.eval("JSON.stringify(__runPhishingTests(PhishingCore))")
ph_result = json.loads(ph_raw)
print(f"단위 테스트(phishing.js): 통과 {ph_result['passed']}건 / 전체 {ph_result['total']}건 (실패 {ph_result['failed']}건)")
for failure in ph_result["failures"]:
    print("  ✗", failure)
ph_core_check = ctx.eval("typeof PhishingCore.analyzeText === 'function' && typeof PhishingCore.extractUrls === 'function'")
print("코어 노출 확인(phishing.js):", "OK" if ph_core_check else "FAIL")

# 5) phishing.js에 외부 전송·링크 이동 호출이 없는지 정적 확인
ph_source = PHISHING.read_text(encoding="utf-8")
bad_patterns = [r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"sendBeacon", r"\bWebSocket\b", r"\bEventSource\b",
                r"importScripts", r"\.submit\s*\(", r"window\.open\s*\(", r"location\.href\s*=",
                r"location\.assign", r"location\.replace"]
network_ok = True
for pat in bad_patterns:
    if re.search(pat, ph_source):
        print("  ✗ phishing.js 금지 패턴:", pat)
        network_ok = False
if re.findall(r"https?://[a-zA-Z0-9./_-]+", ph_source):
    print("  ✗ phishing.js 외부 URL 문자열 존재")
    network_ok = False
print("phishing.js 외부 전송·링크 이동 0:", "OK" if network_ok else "FAIL")


def run_core(js_path, tests_path, runner, core_name):
    c = quickjs.Context()
    c.eval(js_path.read_text(encoding="utf-8"))
    c.eval(tests_path.read_text(encoding="utf-8"))
    out = json.loads(c.eval(f"JSON.stringify({runner}({core_name}))"))
    print(f"단위 테스트({js_path.name}): 통과 {out['passed']}건 / 전체 {out['total']}건 (실패 {out['failed']}건)")
    for failure in out["failures"]:
        print("  ✗", failure)
    exposed = bool(c.eval(f"typeof {core_name} === 'object' && {core_name} !== null"))
    print(f"코어 노출 확인({js_path.name}):", "OK" if exposed else "FAIL")
    return out, exposed


email_result, email_ok = run_core(EMAIL, EMAIL_TESTS, "__runEmailHeaderTests", "EmailHeaderCore")
regex_result, regex_ok = run_core(REGEX_CORE, REGEX_TESTS, "__runRegexToolTests", "RegexToolCore")
hash_result, hash_ok = run_core(HASH, HASH_TESTS, "__runHashToolTests", "HashCore")

# 6) 신규 JS: 외부 전송·링크 이동 호출이 없는지 정적 확인 (regex-worker의 로컬 importScripts만 허용)
new_bad_patterns = [r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"sendBeacon", r"\bWebSocket\b", r"\bEventSource\b",
                    r"\.submit\s*\(", r"window\.open\s*\(", r"location\.href\s*=", r"location\.assign",
                    r"location\.replace"]
new_ok = True
for name in ("email-header.js", "regex-core.js", "regex-worker.js", "regex-tool.js", "hash-tool.js"):
    src = (ROOT / name).read_text(encoding="utf-8")
    for pat in new_bad_patterns:
        if re.search(pat, src):
            print(f"  ✗ {name} 금지 패턴:", pat)
            new_ok = False
    if re.findall(r"https?://[a-zA-Z0-9./_-]+", src):
        print(f"  ✗ {name} 외부 URL 문자열 존재")
        new_ok = False
    if name != "regex-worker.js" and "importScripts" in src:
        print(f"  ✗ {name} importScripts 사용")
        new_ok = False
print("신규 JS 외부 전송·링크 이동 0:", "OK" if new_ok else "FAIL")

all_ok = (result["failed"] == 0 and ph_result["failed"] == 0 and core_check and ph_core_check and network_ok
          and email_result["failed"] == 0 and regex_result["failed"] == 0 and hash_result["failed"] == 0
          and email_ok and regex_ok and hash_ok and new_ok)
sys.exit(0 if all_ok else 1)
