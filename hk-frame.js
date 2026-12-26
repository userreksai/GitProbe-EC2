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
   pilot=data[0];txt("vstatus","已验证 · "+pilot.value+" · "+pilot.cidr);txt("estatus","可读取已批准的资源选项")
  }else{
   const t=data.target,opts=data.options;
   if(t.account!==pilot.account||t.region!==pilot.region||t.id!=="hk-test"||opts.networks.length!==1||opts.networks[0].id!==pilot.value)throw Error("06 目标与 05 实验 VPC 不一致，已阻止加载。");
   targets=[t];fill("target",targets,x=>x.app+" / "+x.environment+" / "+x.site.toUpperCase());txt("region",t.region+" · "+t.account);
   inv=opts;fill("image",inv.images,x=>x.label+" · "+x.arch);fill("vpc",inv.networks,x=>x.label);fill("key",inv.keys,x=>x.id);
   $("disk").value="";net();show("fields",true);$("review").disabled=false;
   txt("estatus","已加载 · "+inv.images.length+" 个镜像 / "+inv.types.length+" 个规格 / "+inv.networks[0].subnets.length+" 个子网")
  }
 }catch(err){clearData();txt(kind==="vpcs"?"vstatus":"estatus","核验失败");warn(err)}
 finally{finish()}
});
$("vcheck").onclick=()=>check("vpcs");$("reload").onclick=()=>check("options");
$("request").onsubmit=e=>{
 e.preventDefault();if(!inv)return;
 const d=value();if(!d.params.type||!d.params.groups.length||d.params.groups.length>5||d.params.reason.length<10)return warn(Error("请填写至少 10 个字的用途并选择匹配规格及 1–5 个安全组。"));
 warn();details($("details"),d);$("dialog").showModal()
};
$("cancel").onclick=()=>$("dialog").close();
$("vpc").onchange=net;$("image").onchange=compatible;$("subnet").onchange=compatible;
$("request").oninput=e=>{if(e.target.tagName!=="SELECT")summary()};$("type").onchange=summary;$("key").onchange=summary;
show("entry",true);txt("badge","香港 · 只读取数");txt("subtitle","验证现有 VPC 后，从 AWS 加载本次申请允许使用的选项。");
txt("hint","当前仅核对参数，不会提交 PR");txt("warning","取数验证完成。当前页面没有写入权限，正式入口启用后需重新填写申请。");
txt("review","核对参数");txt("cancel","返回表单");$("send").remove();
$("target").add(new Option("等待香港目标返回",""));$("target").disabled=true;
