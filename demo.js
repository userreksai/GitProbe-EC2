function mock(path,b,key){
 const options=[{id:"hk-test",app:"订单服务",environment:"测试",site:"hk",region:"ap-east-1"},{id:"sg-dev",app:"数据服务",environment:"开发",site:"sg",region:"ap-southeast-1"}];
 if(path==="targets")return {targets:options};
 if(path==="requests"&&!b)return records;
 if(path==="requests"){
  let old=records.find(x=>x.key===key);if(old)return old;
  const r={...b,key,id:"DEMO-"+String(records.length+1).padStart(3,"0"),created:Date.now()/1000,stage:"review"};records.unshift(r);return r;
 }
 if(path==="preview")return {};
 let t=options.find(x=>path.endsWith(x.id)),region=t.region,site=t.site;
 function network(n){
  const suffix=site+"-"+n;
  return {id:"vpc-demo-"+suffix,label:site.toUpperCase()+" · "+(n===1?"业务测试网络":"集成测试网络"),
  subnets:["a","b"].map((z,i)=>({id:"subnet-demo-"+suffix+z,zone:region+z,label:"private-"+z,cidr:"10."+n+"."+i+".0/24"})),
  groups:["app-internal","ops-vpn"].map((name,i)=>({id:"sg-demo-"+suffix+i,label:name}))};
 }
 return {images:[{id:"ami-demo-ubuntu",label:"Ubuntu 24.04 LTS",arch:"x86_64",minimum:8},{id:"ami-demo-al2023",label:"Amazon Linux 2023",arch:"arm64",minimum:10},{id:"ami-demo-data",label:"Ubuntu 数据镜像",arch:"x86_64",minimum:40}],
 types:[["t3.micro","x86_64",1],["t3.small","x86_64",2],["t4g.small","arm64",2],["t4g.medium","arm64",4]].map(([id,arch,memory])=>({id,arch:[arch],memory,cpu:2,zones:id==="t3.small"?[region+"a"]:[region+"a",region+"b"]})),
 networks:[network(1),network(2)],keys:[{id:site+"-ops-demo",fingerprint:"DEMO • 27:cf:36:8d:14:92"}],max_disk:site==="hk"?100:60,snapshot:"offline"};
}
