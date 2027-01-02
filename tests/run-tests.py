#!/usr/bin/env python3
"""Node.js 없이 QuickJS로 app.js·phishing.js 코어와 단위 테스트를 실행하는 검증 스크립트."""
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

# 1) 구문 검증 (esprima 파싱)
for path in (APP, PHISHING, TESTS, PHISHING_TESTS):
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

sys.exit(1 if (result["failed"] or ph_result["failed"] or not core_check or not ph_core_check or not network_ok) else 0)
