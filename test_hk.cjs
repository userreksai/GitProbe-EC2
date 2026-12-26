const {chromium}=require("playwright"),fs=require("fs"),assert=require("node:assert/strict");
const text=name=>fs.readFileSync(name,"utf8");
(async()=>{
 const browser=await chromium.launch({headless:true,...(process.env.CHROME?{executablePath:process.env.CHROME}:{})});
 try{
  const w=JSON.parse(text("Appsmith-EC2.json")).pageList[0].unpublishedPage.layouts[0].dsl.children[0];
  assert.equal(w.source,""); assert.equal(w.srcDoc,text("Ec2Request-srcDoc.html"));assert(!w.srcDoc.includes("invalid/"));
  const page=await browser.newPage({viewport:{width:1160,height:810}}),errors=[];
  page.on("pageerror",e=>errors.push(e.message));
  page.setDefaultTimeout(3500);
  await page.route("**/*",req=>req.fulfill({contentType:"text/html",body:'<style>body{margin:0}iframe{width:100%;height:100vh;border:0}</style><iframe sandbox="allow-scripts allow-forms allow-modals"></iframe>'}));
  await page.goto("https://appsmith.example.invalid/");
  await page.evaluate(([doc,event])=>{
   const frame=document.querySelector("iframe");
   const sample={account:"111122223333",region:"ap-east-1",name:"example-pilot-vpc",cidr:"192.0.2.0/24",value:"vpc-12345678"};
   window.Ec2Request={};
   window.GetPilotVpcs={run:async()=>[sample]};
   window.GetEc2Options={run:async()=>({target:{...sample,id:"hk-test",site:"hk",app:"gitprobe-lab",environment:"test"},
    options:{images:[{id:"ami-12345678",arch:"x86_64",minimum:8,label:"Linux"}],types:[{id:"t3.micro",arch:["x86_64"],memory:1,cpu:2,zones:["ap-east-1a"]}],
    networks:[{id:window.mismatch?"vpc-wrong":sample.value,label:sample.name,groups:[{id:"sg-12345678",label:"ops"}],subnets:[{id:"subnet-12345678",zone:"ap-east-1a",cidr:"192.0.2.0/27",label:"test"}]}],
    keys:[{id:"ops",fingerprint:"demo"}],max_disk:100,snapshot:"test"}})};
   window.postWindowMessage=(msg,to,origin)=>{if(to!=="Ec2Request")throw Error("frame target");frame.contentWindow.postMessage(msg,origin)};
   window.eventSource=event;
   window.addEventListener("message",e=>{if(e.source===frame.contentWindow){window.Ec2Request.message=e.data;Function(window.eventSource.trim().slice(2,-2))()}});
   frame.srcdoc=doc;
  },[w.srcDoc,text("01-onMessageReceived.txt")]);
  const f=page.frameLocator("iframe");
  await f.locator("#vcheck").waitFor();
  if(process.env.HK_SCREEN)await page.screenshot({path:process.env.HK_SCREEN});
  await f.locator("#vcheck").click();
  await f.getByText(/已验证/).waitFor();
  await page.evaluate(event=>window.eventSource=event,text("02-onMessageReceived.txt"));
  await f.locator("#vcheck").click();await f.getByText(/已验证/).waitFor();
  await f.locator("#reload").click(); await f.locator("#fields").waitFor();
  await f.locator("#name").fill("ec2-test");await f.locator("#reason").fill("验证业务订单链路，使用三天");await f.locator("#groups input").check();await f.locator("#review").click();await f.locator("#dialog").waitFor();
  assert.equal(await f.locator("#send").count(),0);await f.locator("#cancel").click();
  await page.evaluate(()=>{
   const original=window.GetEc2Options.run;
   window.GetEc2Options.run=async()=>{
    const result=await original();
    const opts=result.options, pilot=opts.networks[0];
    opts.keys=[{id:"demo.pem",type:"ed25519",fingerprint:"test"}];
    opts.networks.push({...pilot,id:"vpc-second",label:"Network B",groups:[{id:"sg-other",label:"other"}]});
    pilot.subnets=[];
    return result
   }
  });
  await f.locator("#reload").click();await f.getByText(/2 个 VPC/).waitFor();
  assert.equal(await f.locator("#key").inputValue(),"");
  await f.locator("#key").selectOption("demo.pem");assert.equal(await f.locator("#key").inputValue(),"demo.pem");
  assert.equal(await f.locator("#review").isDisabled(),true);
  assert.match(await f.locator("#subid").textContent(),/暂无子网/);
  assert.equal(await f.locator("#type").inputValue(),"t3.micro");
  await f.locator("#groups input").check();
  await f.locator("#vpc").selectOption("vpc-second");
  assert.equal(await f.locator("#groups input:checked").count(),0);
  assert.equal(await f.locator("#groups input").inputValue(),"sg-other");
  assert.equal(await f.locator("#review").isDisabled(),false);
  await page.evaluate(()=>{const old=window.GetEc2Options.run;window.GetEc2Options.run=async()=>{const d=await old(); d.options.keys=[];return d}});
  await f.locator("#reload").click();await f.getByText(/0 个密钥对/).waitFor();
  assert.equal(await f.locator("#key option").count(),1);
  await page.evaluate(()=>window.mismatch=true);await f.locator("#reload").click();await f.locator("#notice").waitFor();
  assert.equal(await f.locator("#review").isDisabled(),true);
  assert.deepEqual(errors,[]);console.log("OK: two staged bindings, HK VPC, options, review only, mismatch blocked")
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
