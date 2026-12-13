const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const source=fs.readFileSync('web/ipdns.js','utf8');
function harness(){
 const nodes={},calls=[],messages=[];let html='';
 const node=id=>nodes[id]||(nodes[id]={textContent:'',innerHTML:'',value:'',options:[],addEventListener(name,fn){this[name]=fn;},insertAdjacentHTML(){}});
 node('hktDHCPForm').server_id={value:'4',addEventListener(name,fn){this[name]=fn;}};
 const c=vm.createContext({$:node,modal:value=>html=value,notice:m=>messages.push(m),esc:s=>String(s??'').replaceAll('<','&lt;'),location:{origin:'https://example.test'},api:async(path,method)=>{calls.push({path,method:method||'GET'});return path.endsWith('/tasks')?{tasks:[],has_more:false}:{job:null,current_ip:'42.2.1.2',verified_ip_change:false};}});
 vm.runInContext(source,c);
 vm.runInContext("ipdnsData={connections:[{id:8,name:'HKT DHCP VPS #4',kind:'change_ip',config:{provider:'agent_dhcp',server_id:4}}],servers:[{id:4,name:'<HKT>'}]}",c);
 return {c,nodes,calls,messages,html:()=>html,node};
}
test('HKT test entry opens its associated VPS tasks and status using GET only',async()=>{
 const h=harness();h.c.testIPConnection(8);await new Promise(r=>setImmediate(r));
 assert.match(h.html(),/下发任务记录/);assert.match(h.html(),/&lt;HKT>/);assert.doesNotMatch(h.html(),/id="ipAPITest"/);
 assert.deepEqual(h.calls.map(x=>x.path).sort(),['admin/servers/4/hkt-dhcp/status','admin/servers/4/hkt-dhcp/tasks']);
 assert.ok(h.calls.every(x=>x.method==='GET'));assert.match(h.node('hktDHCPResult').textContent,/42.2.1.2/);assert.match(h.node('hktDHCPResult').textContent,/尚无 DHCP/);
 assert.equal(h.node('hktDHCPAPI').textContent,'');
});
test('deleted or missing HKT associations do not fall back to a different VPS',()=>{
 const h=harness();vm.runInContext('ipdnsData.servers=[{id:9,name:"other"}]',h.c);h.c.testIPConnection(8);
 assert.match(h.messages[0],/VPS 已不存在/);assert.equal(h.html(),'');assert.equal(h.calls.length,0);
 h.c.testIPConnection(99);assert.match(h.messages[1],/API 连接不存在/);
});
test('normal Cloudflare connection still opens the domain read-only form',()=>{
 const h=harness();vm.runInContext('ipdnsData.connections=[{id:9,name:"DNS",kind:"cloudflare",config:{zone_name:"example.com"}}]',h.c);h.c.testIPConnection(9);
 assert.match(h.html(),/id="ipAPITest"/);assert.match(h.html(),/example.com/);assert.equal(h.calls.length,0);
});
test('status request errors are visible in the result area',async()=>{
 const h=harness();h.c.api=async path=>{if(path.endsWith('/tasks'))return {tasks:[],has_more:false};throw Error('会话已过期');};
 h.c.testIPConnection(8);await new Promise(r=>setImmediate(r));assert.equal(h.node('hktDHCPResult').textContent,'读取失败：会话已过期');
});
test('a late status reply for an old VPS cannot overwrite the newly selected VPS',async()=>{
 const h=harness();let release;
 h.c.api=async path=>path.endsWith('/tasks')?{tasks:[],has_more:false}:new Promise(resolve=>release=resolve);
 h.c.testIPConnection(8);h.nodes.hktDHCPForm.server_id.value='9';h.node('hktDHCPResult').textContent='new selection';release({job:null,current_ip:'42.2.1.2'});
 await new Promise(r=>setImmediate(r));assert.equal(h.node('hktDHCPResult').textContent,'new selection');
});
