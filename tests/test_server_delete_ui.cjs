const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const source=fs.readFileSync('web/app.js','utf8');
function harness(role='admin'){
 const calls=[],notices=[],elements={search:{value:''},serverRows:{querySelectorAll:()=>[]},empty:{},emptyText:{},modal:{close(){calls.push('close');}}};
 const c=vm.createContext({Set,Number,Date,me:{role},servers:[{id:1,name:'offline',seen:1,online:false},{id:2,name:'online',online:true},{id:3,name:'new',online:false}],selectedServer:null,
  $:id=>elements[id],confirm:()=>true,api:async(...a)=>calls.push(a),loadServers:async()=>calls.push('reload'),notice:m=>notices.push(m),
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
 const h=harness(),button={disabled:false};h.c.confirm=()=>false;await h.c.deleteServer(1,button);assert.equal(h.calls.length,0);
 let message='';h.c.confirm=m=>(message=m,true);await h.c.deleteServer(1,button);
 assert.match(message,/offline/);assert.match(message,/无法撤销/);
 assert.deepEqual(h.calls,[['servers/1','DELETE'],'reload']);assert.equal(button.disabled,false);
});
test('backend protection is displayed and duplicate deletion is blocked',async()=>{
 const h=harness(),button={disabled:false};let release;
 h.c.api=()=>new Promise((_,reject)=>{release=()=>reject(Error('请先移除故障转移配置'));});
 const first=h.c.deleteServer(1,button);assert.equal(button.disabled,true);
 await h.c.deleteServer(1,button);release();await first;
 assert.deepEqual(h.notices,['请先移除故障转移配置']);assert.equal(button.disabled,false);assert.equal(h.calls.length,0);
});
