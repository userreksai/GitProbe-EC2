const DEMO=false;
const stages={};
const $=id=>document.getElementById(id), txt=(id,v)=>$(id).textContent=v,show=(id,v)=>$(id).hidden=!v;
const val=id=>$(id).value,el=(t,s)=>{const n=document.createElement(t);n.textContent=s;return n};
let inv=null,targets=[],locked=false,waiting=null,pilot=null;
function warn(e){show("notice",!!e);txt("notice",e?e.message:"")}
function clearData(){
 inv=null;show("fields",false);$("review").disabled=true;$("summary").replaceChildren();
 for(const id of ["image","key","type","groups","vpc","subnet"])$(id).replaceChildren()
}
function summary(){
 if(!inv)return;
 const t=selected(targets,"target"),s=spec(),sub=subnet(),im=image(),k=selected(inv.keys,"key");
 txt("finger",k?"指纹　"+k.fingerprint:"取数不需要密钥。使用 SSH 时须持有对应私钥。");
 txt("spec",s?s.cpu+" vCPU · "+s.memory+" GiB"+(sub?"":" · 区域候选，未按子网过滤"):"没有匹配该镜像与可用区的规格");
 draw($("summary"),[["目标",t.app+" / "+t.environment],["区域",t.region],["实例",val("name")||"未命名"],["镜像",im?.label],["规格",s?.id],["可用区",sub?.zone],["系统盘",im?val("disk")+" GiB · gp3":"—"],["数量","1 台"]]);
 const tip=!sub?"该 VPC 暂无可选子网，可切换其他 VPC 查看。":!im?"没有可用镜像。":!s?"没有可用规格。":!network().groups.some(g=>!g.blocked)?"没有符合条件的安全组。":"";
 txt("hint",tip||"仅核对参数，不提交 PR");$("review").disabled=!!tip;
}
function compatible(){
 const im=image(),sub=subnet(),n=network();
 txt("ami",im?.id||"该区域没有匹配的镜像");
 txt("subid",sub?sub.id+"　"+sub.cidr:(!n.subnets.length?"该 VPC 暂无子网。查看选项无需创建子网。":"没有符合私网条件的子网"));
 fill("type",inv.types.filter(x=>(!im||x.arch.includes(im.arch))&&(!sub||x.zones.includes(sub.zone))),x=>x.id+" · "+x.cpu+" vCPU / "+x.memory+" GiB",true);
 const disk=$("disk");disk.min=im?.minimum||8;disk.max=inv.max_disk;
 if(!disk.value||+disk.value<+disk.min)disk.value=Math.min(+disk.max,Math.max(20,+disk.min));
 txt("limit",disk.min+" – "+disk.max+" GiB");summary()
}
function net(){
 const n=network();txt("vpcid",n.id+"　"+(n.cidr||""));
 fill("subnet",n.subnets,s=>(s.label||s.cidr||s.id)+" · "+s.zone+(s.blocked?" · "+s.blocked:""));
 n.subnets.forEach((s,i)=>$("subnet").options[i].disabled=!!s.blocked);
 $("subnet").value=n.subnets.find(x=>!x.blocked)?.id||"";
 $("subnet").disabled=!n.subnets.some(x=>!x.blocked);
 if(!$("subnet").value)$("subnet").replaceChildren(new Option(n.subnets.length?"暂无符合条件的子网":"暂无子网",""),...n.subnets.map(s=>Object.assign(new Option(s.id+" · "+s.blocked,s.id),{disabled:true})));
 $("groups").replaceChildren(...n.groups.map(g=>{
  const l=el("label",""),box=el("input",""),name=el("span",g.label);
  name.append(el("small",g.id+(g.blocked?" · "+g.blocked:"")));box.type="checkbox";box.value=g.id;
  box.disabled=!!g.blocked;l.className="check";l.append(box,name);return l
 }));
 if(!n.groups.length)txt("groups","该 VPC 暂无安全组");
 compatible()
}
function finish(){
 clearTimeout(waiting?.timeout);waiting=null;$("vcheck").disabled=false;$("reload").disabled=!pilot;
}
function check(kind){
 if(waiting)return;
 clearData();warn();if(kind==="vpcs"){pilot=null;txt("vstatus","正在读取香港 VPC…")}
 txt("estatus",kind==="options"?"正在查询正式 AWS 选项…":"请先验证 VPC");
 $("vcheck").disabled=true;$("reload").disabled=true;
 const id=Array.from(crypto.getRandomValues(new Uint8Array(8)),x=>x.toString(16).padStart(2,"0")).join("");
 const timeout=setTimeout(()=>{finish();txt(kind==="vpcs"?"vstatus":"estatus","没有收到返回");warn(Error("请检查 Appsmith 查询名称、onMessageReceived 事件和 API 运行结果。"))},65000);
 waiting={id,kind,timeout};window.parent.postMessage({channel:"gitprobe-ro-06",kind,id},"*")
}
window.addEventListener("message",e=>{
 const r=e.data;
 if(e.source!==window.parent||!waiting||r?.channel!=="gitprobe-ro-result"||r.id!==waiting.id||r.kind!==waiting.kind)return;
 const kind=waiting.kind;
 try{
  if(!r.ok)throw Error("请在 Appsmith 中运行 "+(kind==="vpcs"?"GetPilotVpcs":"GetEc2Options")+" 查看响应状态和权限。");
  const data=r.payload;
  if(kind==="vpcs"){
   if(!Array.isArray(data)||data.length!==1||!/^vpc-[0-9a-f]+$/.test(data[0].value)||!/^\d{12}$/.test(data[0].account)||data[0].region!=="ap-east-1"||!data[0].name||!data[0].cidr)throw Error("05 返回的账号、区域或实验 VPC 与项目记录不一致。");
   pilot=data[0];txt("vstatus","已验证 · "+pilot.value+" · "+pilot.cidr);txt("estatus","可读取香港区域 EC2 资源")
  }else{
   const t=data.target,opts=data.options;
   if(t.account!==pilot.account||t.region!==pilot.region||t.id!=="hk-test"||!opts.networks.some(n=>n.id===pilot.value))throw Error("06 目标与 05 实验 VPC 不一致，已阻止加载。");
   targets=[t];fill("target",targets,x=>x.app+" / "+x.environment+" / "+x.site.toUpperCase());txt("region",t.region+" · "+t.account);
   inv=opts;fill("image",inv.images,x=>x.label+" · "+x.arch);fill("vpc",inv.networks,x=>x.label+" · "+x.id);
   $("vpc").value=pilot.value;
   $("key").replaceChildren(new Option(inv.keys.length?"暂不选择":"当前区域暂无密钥对",""),...inv.keys.map(x=>new Option(x.id+(x.type?" · "+x.type:""),x.id)));
   $("disk").value="";net();show("fields",true);
   txt("estatus","已加载 · "+inv.networks.length+" 个 VPC / "+inv.keys.length+" 个密钥对 / "+inv.images.length+" 个镜像 / "+inv.types.length+" 个规格")
  }
 }catch(err){clearData();txt(kind==="vpcs"?"vstatus":"estatus","核验失败");warn(err)}
 finally{finish()}
});
$("vcheck").onclick=()=>check("vpcs");$("reload").onclick=()=>check("options");
$("request").onsubmit=e=>{
 e.preventDefault();if(!inv||$("review").disabled)return;
 const d=value();if(!d.params.type||!d.params.groups.length||d.params.groups.length>5||d.params.reason.length<10)return warn(Error("请填写至少 10 个字的用途并选择匹配规格及 1–5 个安全组。"));
 warn();details($("details"),d);$("dialog").showModal()
};
$("cancel").onclick=()=>$("dialog").close();
$("vpc").onchange=net;$("image").onchange=compatible;$("subnet").onchange=compatible;
$("request").oninput=e=>{if(e.target.tagName!=="SELECT")summary()};$("type").onchange=summary;$("key").onchange=summary;
show("entry",true);txt("badge","香港 · 只读取数");txt("subtitle","核对原 VPC 后读取香港区域的资源。切换 VPC 可查看关联的子网和安全组。");
txt("hint","当前仅核对参数，不会提交 PR");txt("warning","取数验证完成。当前页面没有写入权限，正式入口启用后需重新填写申请。");
txt("review","核对参数");txt("cancel","返回表单");$("send").remove();
$("target").add(new Option("等待香港目标返回",""));$("target").disabled=true;
