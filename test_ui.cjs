const {chromium}=require("playwright"),assert=require("node:assert/strict"),fs=require("fs");
(async()=>{
const browser=await chromium.launch({headless:true,...(process.env.CHROME?{executablePath:process.env.CHROME}:{})});
try{
const page=await browser.newPage({viewport:{width:1250,height:970}}), errors=[];
page.setDefaultTimeout(4500);
page.on("pageerror",e=>errors.push(String(e)));
const source=JSON.parse(fs.readFileSync("Appsmith-EC2-Demo.json","utf8")).pageList[0].unpublishedPage.layouts[0].dsl.children[0].srcDoc;
await page.route("**/*",route=>route.fulfill({contentType:"text/html",body:'<style>body{margin:0}iframe{border:0;width:100%;height:100vh}</style><iframe sandbox="allow-forms allow-modals allow-scripts"></iframe>'}));
await page.goto("https://test.invalid/");
await page.evaluate(s=>document.querySelector("iframe").srcdoc=s,source);
const f=page.frameLocator("iframe"), l=x=>f.locator("#"+x);
await l("fields").waitFor({state:"visible"});
if(process.env.PREVIEW){await page.setViewportSize({width:1250,height:1305});await page.screenshot({path:process.env.PREVIEW})}
await l("image").selectOption("ami-demo-al2023");
assert.equal(await l("type").inputValue(),"t4g.small");
await l("image").selectOption("ami-demo-data");
assert.equal(await l("disk").inputValue(),"40");
await l("subnet").selectOption({index:1});
assert.equal(await l("type").locator("option").count(),1);
await f.locator("#groups input").first().check();
await l("vpc").selectOption({index:1});
assert.equal(await f.locator("#groups input:checked").count(),0);
await l("target").selectOption("sg-dev");
assert.equal(await l("key").inputValue(),"sg-ops-demo");
await l("name").fill("order-api-01");await l("reason").fill("联调订单模块接口，计划使用三天");
await l("review").click();await l("notice").waitFor({state:"visible"});
await f.locator("#groups input").first().check();
await l("review").click();await l("dialog").waitFor({state:"visible"});await l("send").click();
for(let i=0;i<4;i++)await f.getByText("演示下一步",{exact:false}).click();
assert.match(await l("items").textContent(),/192.0.2.10/);
await page.setViewportSize({width:390,height:820});await l("new").click();
assert(await f.locator("body").evaluate(n=>n.scrollWidth<=n.clientWidth));
assert.deepEqual(errors,[]);console.log("OK: sandboxed iframe, linked fields, cross-target reset, validation, approval demo, mobile");
const live=await browser.newPage();
live.setDefaultTimeout(4000);
live.on("pageerror",e=>errors.push(String(e)));
const host="https://ec2.example.invalid/";
const parent="http://127.0.0.1:18899", wrong="http://127.0.0.1:18898";
const ce="https://portal.example.invalid",prefix=ce+"/gitprobe-ec2/";
let changed=false;
const app=JSON.parse(fs.readFileSync("Appsmith-EC2.json","utf8"));
assert.equal(app.pageList[0].unpublishedPage.layouts[0].dsl.children[0].source,"");
const credential="X".repeat(43);
let submitted=null,calls=[],loseResponse=false,events=[];
await live.clock.install();
await live.route("**/*",async route=>{
 const req=route.request();
 if(req.url()===ce+"/app")return route.fulfill({contentType:"text/html",body:
  '<style>body{margin:0}iframe{width:100%;height:100vh;border:0}</style><iframe id="iframe-Ec2Request" src="/gitprobe-ec2/"></iframe>'});
 if(req.url()===prefix)return route.fulfill({contentType:"text/html",
  body:fs.readFileSync("form.html","utf8").replace(/<section id="login"[\s\S]*?<\/section>/,""),
  headers:{"Content-Security-Policy":"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"}});
 if([parent+"/",wrong+"/"].includes(req.url()))return route.fulfill({contentType:"text/html",body:
  '<style>body{margin:0}iframe{width:100%;height:100vh;border:0}</style><iframe id="iframe-Ec2Request" src="'+host+'"></iframe>'});
 if(req.url()===host)return route.fulfill({contentType:"text/html",body:fs.readFileSync("form.html","utf8"),
  headers:{"Content-Security-Policy":"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors "+parent}});
 const endpoint=req.url().split("/api/v2/")[1];
 calls.push([req.method(),endpoint,req.headers()["authorization"]]);
 const fromCE=req.url().startsWith(prefix);
 if(fromCE){
  const headers=await req.allHeaders();
  assert.equal(headers.cookie,"SESSION=demo-session");
  assert.equal(headers.authorization,undefined);
  assert.equal(headers["x-gitprobe-ui"],"ec2");
  if(endpoint!=="targets")assert.equal(headers["x-gitprobe-viewer"],"one@example.org");
  if(req.method()==="POST")assert.equal(headers.origin,ce);
  if(changed)return route.fulfill({status:403,json:{detail:"登录账号已变化，请刷新 Appsmith"}});
 }else if(req.headers()["authorization"]!=="Bearer "+credential)return route.fulfill({status:401,json:{detail:"凭证无效"}});
 let payload={};
 if(endpoint==="targets")payload={user:"ops.hk",targets:[{id:"hk-test",app:"test",region:"ap-east-1",environment:"test",site:"hk",auto_merge:true},{id:"hk-rds",app:"test",region:"ap-east-1",environment:"test",site:"hk",product:"rds",auto_merge:true}]};
 if(endpoint==="options/hk-test")payload={images:[{id:"ami-demo",arch:"arm64",minimum:10,label:"Test Linux"}],types:[{id:"t4g.micro",cpu:2,memory:1,arch:["arm64"],zones:["ap-east-1a"]}],keys:[{id:"test",fingerprint:"mock"}],networks:[{id:"test",label:"Test",groups:[{id:"sg-test",label:"ops"}],subnets:[{id:"subnet-test",zone:"ap-east-1a",label:"subnet",cidr:"10.0.0.0/24"}]}],max_disk:80,snapshot:"test"};
 if(endpoint==="requests"){
  if(req.method()==="POST"){
   assert.equal(req.headers()["expected-merge"],"auto");
   events.push(req.headers()["idempotency-key"]);
   submitted={...req.postDataJSON(),id:events.at(-1),stage:"merging",pr:12,url:"https://git.example.invalid/pulls/12",created:1700000000};
   if(loseResponse){loseResponse=false;return route.abort()}
   payload={id:submitted.id}
  } else payload=submitted?[submitted,{id:"other",product:"rds",stage:"done",created:1700000000,params:{name:"other-product-row"}}]:[]
 }
 if(fromCE&&endpoint==="targets")payload.user="one@example.org";
 return route.fulfill({json:payload});
});
await live.goto(host);await live.fill("#token",credential);await live.click("#auth button");
await live.fill("#name","test-order");await live.fill("#reason","演示申请和审核流程不会连接云服务");await live.check("#groups input");
await live.click("#review");await live.locator("#dialog").waitFor();assert.match(await live.locator("#warning").textContent(),/自动合并到 main/);
await live.click("#send");await live.locator("#items a").waitFor();
assert.match(submitted.id,/^[a-f0-9]{32}$/);
assert.equal(await live.locator("#target option").count(),1);
assert.doesNotMatch(await live.locator("#items").textContent(),/other-product-row/);
assert.equal(submitted.params.type,"t4g.micro");assert(!JSON.stringify(submitted).includes(credential));
assert.deepEqual(calls.map(x=>x.slice(0,2)),[["GET","targets"],["GET","options/hk-test"],["POST","preview"],["POST","requests"],["GET","requests"]]);
assert.deepEqual(errors,[]);console.log("OK: live form with intercepted API, personal login, preview, idempotent POST, PR link");
await live.goto(wrong+"/");
assert.equal(await live.frameLocator("iframe").locator("#token").count(),0);
await live.goto(parent+"/");
const frame=live.frameLocator("#iframe-Ec2Request"),field=id=>frame.locator("#"+id);
await field("token").fill(credential);await frame.locator("#auth button").click();
await field("optionsInfo").waitFor();assert.match(await field("optionsInfo").textContent(),/hk-test/);
await field("name").fill("hk-ec2-check-01");await field("reason").fill("验证 EC2 申请、合并与投递流程，首单在 AWS 审批时拒绝。");
await frame.locator("#groups input").check();
if(process.env.EMBED_PREVIEW){
 await live.setViewportSize({width:1210,height:1450});await live.screenshot({path:process.env.EMBED_PREVIEW});
}
await field("review").click();await field("dialog").waitFor();assert.equal(events.length,1);
loseResponse=true;
await field("send").click();await field("error").waitFor();
await field("send").click();await field("items").locator("a").waitFor();
assert.equal(events.length,3);assert.equal(events[1],events[2]);assert.notEqual(events[1],events[0]);
assert.ok((await field("receipt").textContent()).includes(submitted.id));
await frame.locator("details summary").click();
Object.assign(submitted,{stage:"approval",sha:"1".repeat(40),version:"v12",execution:"demo-execution"});
await live.clock.fastForward(16000);
await frame.getByText("待 AWS 审批").waitFor();
assert.match(await field("items").textContent(),/v12/);
assert.ok(await frame.locator("details").evaluate(x=>x.open));
await field("new").click();await field("optionsInfo").waitFor();
const count=calls.length;await live.clock.fastForward(20000);
assert.equal(calls.length,count);assert.equal(live.url(),parent+"/");assert.equal(live.context().pages().length,1);
assert.deepEqual(errors,[]);console.log("OK: URL iframe, CSP rejects wrong parent, same-page login, retry, polling, no navigation");
await live.context().addCookies([{name:"SESSION",value:"demo-session",httpOnly:true,secure:true,url:ce+"/"}]);
await live.goto(ce+"/app");await field("optionsInfo").waitFor();
assert.equal(await field("login").count(),0);assert.equal(await field("token").count(),0);
assert.equal(await field("badge").textContent(),"one@example.org");
assert.equal(await field("exit").isVisible(),false);
await field("name").fill("hk-session-test");await field("reason").fill("在原应用内验证两人登录和申请记录隔离。");
await frame.locator("#groups input").check();
if(process.env.CE_PREVIEW)await live.screenshot({path:process.env.CE_PREVIEW,fullPage:true});
await field("review").click();await field("dialog").waitFor();
await field("send").click();await field("items").locator("a").waitFor();
assert.equal(live.url(),ce+"/app");assert.equal(live.context().pages().length,1);
changed=true;await field("refresh").click();await field("notice").waitFor();
assert.equal(await field("items").textContent(),"");assert.equal(await field("token").count(),0);
assert.match(await field("notice").textContent(),/登录账号已变化/);
assert.deepEqual(errors,[]);console.log("OK: CE same-origin iframe, session only, no manual login, no redirect, identity switch clears history");
}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
