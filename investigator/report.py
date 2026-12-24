"""Self-contained report. No scripts, remote assets or raw event markup."""
from html import escape

NAMES = {"write": "文件写入", "start": "进程启动", "load": "模块加载",
         "connect": "主机连接", "zeek": "网络观测"}
LINKS = {"same_path": "同主机、同完整路径，写入先于加载",
         "same_process": "进程实例与映像匹配",
         "same_flow": "双方记录的协议、地址和端口吻合",
         "address_hint": "根据近期出站连接推断接收主机的地址",
         "preceded_write": "共享连接先于文件写入，传输内容未知"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#f1f5f6;color:#152e3c;font:16px/1.6 system-ui,sans-serif}
header{padding:38px 6%;background:#112a39;color:#fff}header div,main{max-width:1100px;margin:auto}
main{padding:20px}h1,h2,p{margin:.35em 0}small{color:#78e1c0;font:600 13px monospace;letter-spacing:2px}
section,details{background:white;border:1px solid #d7e3e5;padding:16px 22px;border-radius:10px;margin:12px 0}
a{color:#006856;font:bold 14px monospace;text-decoration:none;background:#e2f4ee;padding:4px 7px;border-radius:4px}
summary{cursor:pointer}summary span{display:inline-block;min-width:72px;color:#087260;font-weight:700}
code,dd,summary{overflow-wrap:anywhere}dt{font-weight:bold}dd{margin:0}details:target{outline:3px solid #009880}
li{padding:5px 0}.weak{color:#86470b}code{font-size:14px}p.sub{color:#4c6572}
"""


def _link(eid):
    safe = escape(eid)
    return f'<a href="#{safe}">{safe}</a>'


def _render_actor(role, actor):
    links = actor.get("links")
    if isinstance(links, list):
        if not links:
            ids = " ".join(map(_link, actor.get("insufficient_ids", [])))
            return f"<p>{escape(role)} · insufficient　{ids}</p>"
        parts = [f'{escape(item["link"])} (' + " ".join(map(_link, item["ids"])) + ")" for item in links]
        return f"<p>{escape(role)} · " + "；".join(parts) + "</p>"
    return f'<p>{escape(role)} · {escape(actor["link"])}　' + " ".join(map(_link, actor["ids"])) + "</p>"


def html(report):
    events = report["events"]
    hosts = {e["host"] for e in events if e["host"]}
    pieces = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8">',
              '<meta name="viewport" content="width=device-width,initial-scale=1">',
              '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
              '<title>多源日志调查 · 证据时间线</title>', f'<style>{CSS}</style>',
              '<header><div><small>APT LOG INVESTIGATOR  /  EVIDENCE REVIEW</small>',
              '<h1>多源日志调查</h1>',
              f'{len(events)} 条记录　/　{len(hosts)} 台主机　/　{len(report["findings"])} 条待审关联',
              '</div></header><main>']
    for i, finding in enumerate(report["findings"], 1):
        pieces.append(f"<section><h2>#{i:02d}　文件写入与跨进程加载</h2>")
        pieces.append('<p>直接记录　' + " ".join(map(_link, finding["primary"])) + "</p>")
        if finding["context"]:
            pieces.append('<p>网络背景　' + " ".join(map(_link, finding["context"])) + "</p>")
        pieces.append('<ul>')
        for link in finding["links"]:
            css = ' class="weak"' if link["level"] == "context" else ""
            pieces.append(f'<li{css}>{_link(link["a"])} ↔ {_link(link["b"])}　{LINKS[link["relation"]]}</li>')
        pieces.append('</ul><p class="sub">缺少内容哈希或共享审计时，时间顺序无法证明文件来源或恶意意图。</p>')
        if "advisory" in finding:
            advisory = finding["advisory"]
            meta = []
            if advisory.get("tool_used"):
                meta.append(f'tool={escape(advisory["tool_used"])}')
            if isinstance(advisory.get("models"), dict):
                m = advisory["models"]
                meta.append(f'models={escape(str(m.get("investigator", "")))}/{escape(str(m.get("reviewer", "")))}')
            suffix = f"　({', '.join(meta)})" if meta else ""
            pieces.append("<p>模型复核　" + escape(advisory["status"]) + suffix + "</p>")
            for role in ("investigator", "reviewer"):
                if role in advisory:
                    pieces.append(_render_actor(role, advisory[role]))
        pieces.append("</section>")
    if not report["findings"]:
        pieces.append("<section>未发现符合当前条件的写入与加载组合。仍可逐条核对原始记录。</section>")
    pieces.append("<h2>证据时间线</h2><p>按 UTC 排序。展开一条记录，核对来源与进程标识。</p>")
    for e in events:
        pieces.append(f'<details id="{escape(e["id"])}"><summary><span>{escape(e["id"])}</span>'
                      f'<code>{escape(e["time"][11:23])}</code>　{NAMES[e["kind"]]}　'
                      f'{escape(e["host"] or "Zeek")}　{escape(e["target"] or e["image"])}</summary><dl>')
        for key, label in (("ref", "来源"), ("time", "时间"), ("process", "进程实例"),
                           ("image", "进程映像"), ("parent", "父进程实例"), ("parent_image", "父进程映像"),
                           ("target", "目标")):
            if e.get(key):
                pieces.append(f"<dt>{label}</dt><dd><code>{escape(e[key])}</code></dd>")
        pieces.append("</dl></details>")
    pieces.append("</main></html>")
    return "\n".join(pieces)
