from appsmith import HERE, make
import json

def build():
    src=(HERE/"form.html").read_text(encoding="utf8")
    html=src.split('<script>')[0]
    html=html.replace('<button id="reload">↻　刷新资源</button></div>',"""</div>
<section style="margin:0 0 16px">
<div class="line"><button id="vcheck" class="primary" type="button">1　验证现有 VPC</button><span id="vstatus">等待 GetPilotVpcs</span></div>
<div class="line" style="margin-top:12px"><button id="reload" type="button" disabled>2　读取 EC2 选项</button><span id="estatus">请先验证 VPC</span></div>
</section>""")
    html=html.replace('离线演示','香港 · 只读取数').replace('申请 EC2 实例','EC2 申请 · 取数验证')
    js=(HERE/"hk-frame.js").read_text(encoding="utf8")
    html=html.replace('登录密钥对<select id="key" required>', '登录密钥对（取数时可不选）<select id="key">')
    js=js[:js.index('function clearData')] + src[src.index('function fill('):src.index('function summary(')] + src[src.index('function details('):src.index('$("request").onsubmit=')] + js[js.index('function clearData'):]
    html+='<script>\n'+js+'\n</script></body></html>'
    assert "{{" not in html and 'fetch(' not in html and 'id="vcheck"' in html and 'mock(' not in html
    app,_=make("https://localhost/")
    app["exportedApplication"].update(name="GitProbe EC2 HK 06",slug="gitprobe-ec2-hk-06")
    for k in ("publishedPage","unpublishedPage"):
        w=app["pageList"][0][k]["layouts"][0]["dsl"]["children"][0]
        w.update(source="",srcDoc=html,bottomRow=160)
        app["pageList"][0][k]["layouts"][0]["dsl"]["bottomRow"]=1620
    (HERE/"Ec2Request-srcDoc.html").write_bytes(html.encode("utf8"))
    (HERE/"Ec2Request-srcDoc.txt").write_bytes(html.encode("utf8"))
    (HERE/"Appsmith-EC2.json").write_text(json.dumps(app,ensure_ascii=False,indent=2),encoding="utf8")

if __name__=="__main__":
    build()
