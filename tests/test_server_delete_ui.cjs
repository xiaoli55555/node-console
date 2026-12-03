const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const source=fs.readFileSync('web/app.js','utf8');
function harness(role='admin'){
 const calls=[],notices=[],elements={search:{value:''},serverRows:{querySelectorAll:()=>[]},empty:{},emptyText:{},modal:{close(){calls.push('close');}}};
 const c=vm.createContext({Set,Number,Date,me:{role},servers:[{id:1,name:'offline',seen:1,online:false},{id:2,name:'online',online:true},{id:3,name:'new',online:false}],selectedServer:null,
  $:id=>elements[id],confirm:()=>true,api:async(...a)=>{calls.push(a);return {server:{id:1,name:'offline'},blockers:[],bindings:[],connections:[],sources:[],confirmation:'checked'};},loadServers:async()=>calls.push('reload'),notice:m=>notices.push(m),modal:html=>elements.dialog=html,
  esc:String,isCPUHot:()=>false,publicIPMarkup:()=>'',resourceGauge:()=>'',resourceCPU:()=>0,resourceMemory:()=>0,metric:()=>'',networkMeters:()=>'',formatBytes:()=>'',totalTraffic:()=>0,connectionCounters:()=>'',formatUptime:()=>'',canReboot:()=>false,rebootReason:()=>'',commandLabel:()=>'',animateMetricTransitions:()=>{}});
 vm.runInContext(source.slice(source.indexOf('const deletingServers='),source.indexOf("$('search').oninput=")),c);
 return {c,calls,notices,elements};
}
test('offline and pending devices show an enabled delete button independently of reboot',()=>{
 const h=harness();h.c.renderServers();const html=h.elements.serverRows.innerHTML;
 assert.match(html,/data-delete-server="1" class="danger" >删除/);
 assert.match(html,/data-delete-server="3"/);assert.doesNotMatch(html,/data-delete-server="2"/);
 assert.match(html,/data-reboot="1"[^>]*disabled/);
 const client=harness('client');client.c.renderServers();assert.doesNotMatch(client.elements.serverRows.innerHTML,/data-delete-server/);
});
test('cancel does not delete; confirmation submits only panel deletion',async()=>{
 const h=harness(),button={disabled:false};h.c.confirm=()=>false;await h.c.deleteServer(1,button);assert.deepEqual(h.calls,[['servers/1/deletion']]);h.calls.length=0;
 let message='';h.c.confirm=m=>(message=m,true);await h.c.deleteServer(1,button);
 assert.match(message,/offline/);assert.match(message,/无法撤销/);
 assert.equal(h.calls[0][0],'servers/1/deletion');assert.equal(h.calls[1][0],'servers/1');assert.equal(h.calls[1][1],'DELETE');assert.equal(h.calls[1][2].confirmation,'checked');assert.equal(h.calls[2],'reload');assert.equal(button.disabled,false);
});
test('blocking dependencies are displayed persistently without confirmation or DELETE',async()=>{
 const h=harness();h.c.api=async()=>({server:{name:'offline'},blockers:['轮换 #7：请先停止并删除计划']});h.c.confirm=()=>{throw Error('must not confirm');};
 await h.c.deleteServer(1,{disabled:false});assert.match(h.elements.dialog,/轮换 #7/);assert.match(h.elements.dialog,/均未删除/);assert.equal(h.calls.length,0);
});
test('confirmation explains retained shared credentials and their current VPS users',async()=>{
 const h=harness();let message='';h.c.api=async()=>({server:{name:'offline'},blockers:[],bindings:[{id:1}],connections:[{name:'MoonVM',preserve:true,used_by:[{id:2,name:'serving'}]}],sources:[],confirmation:'checked'});
 h.c.confirm=m=>(message=m,false);await h.c.deleteServer(1,{disabled:false});assert.match(message,/MoonVM（serving #2仍在使用）/);assert.match(message,/1 条面板 DNS 绑定/);
});
test('backend protection is displayed and duplicate deletion is blocked',async()=>{
 const h=harness(),button={disabled:false};let release;
 h.c.api=()=>new Promise((_,reject)=>{release=()=>reject(Error('请先移除故障转移配置'));});
 const first=h.c.deleteServer(1,button);assert.equal(button.disabled,true);
 await h.c.deleteServer(1,button);release();await first;
 assert.deepEqual(h.notices,['请先移除故障转移配置']);assert.equal(button.disabled,false);assert.equal(h.calls.length,0);
});
