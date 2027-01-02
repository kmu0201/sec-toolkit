/* 정규식 실행 전용 워커 — 무거운(백트래킹이 많은) 패턴이 화면을 멈추지 않도록
   별도 스레드에서 실행한다. regex-tool.js가 제한 시간(0.4초)을 넘기면 워커를 종료한다. */
importScripts("regex-core.js");

self.onmessage = function (event) {
  var data = event.data || {};
  var res = self.RegexToolCore.runRegex(data.pattern, data.flags, data.text);
  var rep = res.ok
    ? self.RegexToolCore.replaceText(data.pattern, data.flags, data.text, data.replacement)
    : null;
  self.postMessage({ id: data.id, result: res, replace: rep });
};
