const $=id=>document.getElementById(id);
const make=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e};
const pct=v=>(100*v).toFixed(2)+'%';
let meta=null,inputs=new Map(),revision=0;
let activePage=location.pathname==='/manual'?'manual':'live';
function page(name,push=true){
  activePage=name;const url=name==='manual'?'/manual':'/';
  if(push&&location.pathname!==url)history.pushState({page:name},'',url);
  $('page-live').hidden=name!=='live';$('page-manual').hidden=name!=='manual';
  $('topbar-title').textContent=name==='live'?'Live Detection':'Manual Check';
  document.title='SENTINEL | '+(name==='live'?'Live Detection':'Manual Check');
  for(const a of document.querySelectorAll('nav [data-page]')){const current=a.dataset.page===name;a.classList.toggle('active',current);if(current)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
  document.body.classList.remove('menu-open');$('mobile-menu').setAttribute('aria-expanded','false');
}
for(const a of document.querySelectorAll('nav [data-page]'))a.addEventListener('click',e=>{e.preventDefault();page(a.dataset.page);window.scrollTo(0,0)});
window.addEventListener('popstate',()=>page(location.pathname==='/manual'?'manual':'live',false));
$('collapse-sidebar').addEventListener('click',()=>{const collapsed=document.body.classList.toggle('sidebar-collapsed');$('collapse-sidebar').setAttribute('aria-expanded',String(!collapsed))});
$('mobile-menu').addEventListener('click',()=>{const open=document.body.classList.toggle('menu-open');$('mobile-menu').setAttribute('aria-expanded',String(open))});
page(activePage,false);

function renderFields(){for(const f of meta.fields){const wrap=make('div',undefined,'field'),label=make('label',f.name),input=make('input'),unit=make('span',f.unit,'unit'),help=make('small',f.description);input.id='f-'+f.key;label.htmlFor=input.id;input.type='number';input.step='any';input.required=true;input.min='0';input.addEventListener('input',()=>{revision++;$('result').hidden=true;$('empty').hidden=false});wrap.append(label,unit,input,help);$('fields').append(wrap);inputs.set(f.key,input)}}
function loadExample(ex){revision++;for(const [name,input] of inputs)input.value=ex.features[name];$('result').hidden=true;$('empty').hidden=false;$('error').hidden=true;$('example-note').textContent=`Original label: ${ex.ground_truth}. Curated development example; not an accuracy estimate.`}
function renderExamples(){for(const ex of meta.examples){const label=ex.id==='missed_ssh'?'Missed SSH case':ex.id==='hulk'?'Malicious Hulk':'Normal flow';const button=make('button',label);button.type='button';button.addEventListener('click',()=>loadExample(ex));$('examples').append(button)}loadExample(meta.examples[0])}
function metric(label,value,scope){const card=make('div',undefined,'metric');card.append(make('span',label),make('strong',value),make('small',scope));$('metrics').append(card)}
function renderEvidence(){const o=meta.optimization,b=meta.benchmark.results,selected=o.candidates.tree_pruned,base=o.reference_bytes;metric('Validation recall',pct(selected.scores.validation.recall),'Grouped development sessions');metric('Validation false positives',pct(selected.scores.validation.fpr),'Grouped development sessions');metric('Serialized model reduction',pct(1-selected.artifact_bytes/base),'4,084 B vs 7,115,210 B');metric('Native peak process RAM',(b.native_tree.median.peak_rss_kib/1024).toFixed(2)+' MiB','Cloud validation benchmark');$('bench-note').textContent=`Identical 65,536-score warm batch: native ${(b.native_tree.median.rows_per_s/1e6).toFixed(2)}M rows/s; Python 500-tree forest ${(b.forest500_nine.median.rows_per_s/1e3).toFixed(1)}k rows/s. Capture, loading and this browser are excluded.`}
$('feature-form').addEventListener('submit',async event=>{event.preventDefault();if(!meta||!event.target.reportValidity())return;const features={};for(const [name,input] of inputs)features[name]=Number(input.value);const version=revision;$('run').disabled=true;$('run').textContent='Running native model…';$('error').hidden=true;try{const response=await fetch('/api/predict',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({features})});const value=await response.json();if(version!==revision)return;if(!response.ok)throw new Error(value.error||'Classification failed');$('empty').hidden=true;$('result').hidden=false;const badge=$('classification');badge.textContent=value.classification;badge.className='badge '+value.classification;$('probability').textContent=pct(value.probability);$('meter').value=value.probability;$('process-time').textContent=value.native_process_ms.toFixed(3)+' ms';$('batch-time').textContent=meta.benchmark.results.native_tree.median.ns_per_row.toFixed(1)+' ns/row'}catch(error){if(version===revision){$('error').textContent=error.message;$('error').hidden=false}}finally{$('run').disabled=false;$('run').textContent='Run native classification →'}});
(async()=>{try{const response=await fetch('/api/meta');if(!response.ok)throw new Error('Dashboard metadata unavailable');meta=await response.json();renderFields();renderExamples();renderEvidence()}catch(error){$('error').textContent=error.message;$('error').hidden=false;$('run').disabled=true}})();

// Browser audio is intentionally separate from capture. It is armed by a user gesture.
let audioContext=null,audioEnabled=false,monitorArmed=false;
let muted=localStorage.getItem('sentinel-muted')==='1';
let volume=Math.max(0,Math.min(1,Number(localStorage.getItem('sentinel-volume')??'0.7')||0));
$('alert-volume').value=String(Math.round(volume*100));
function audioStatus(text,state=''){$('audio-status').textContent=text;$('audio-status').className='audio-status '+state}
function audioError(error,state='Blocked'){$('audio-error').hidden=false;$('audio-error').textContent='Alert audio: '+(error?.message||String(error));audioStatus(state,'blocked')}
function setMute(value){muted=value;localStorage.setItem('sentinel-muted',value?'1':'0');$('mute-alerts').textContent=value?'Unmute sound':'Mute sound';$('mute-alerts').setAttribute('aria-pressed',String(value));if(value)audioStatus('Muted');else if(audioEnabled)audioStatus('Enabled','enabled');else audioStatus('Not enabled')}
setMute(muted);if(!(window.AudioContext||window.webkitAudioContext))audioStatus('Unavailable','blocked');$('volume-value').textContent=Math.round(volume*100)+'%';
$('alert-volume').addEventListener('input',e=>{volume=Number(e.target.value)/100;localStorage.setItem('sentinel-volume',String(volume));$('volume-value').textContent=e.target.value+'%';if(!muted&&audioEnabled)audioStatus(volume?'Enabled':'Volume off',volume?'enabled':'')});
async function armAudio(){
  try{const C=window.AudioContext||window.webkitAudioContext;if(!C){audioError(new Error('Web Audio is unavailable in this browser'),'Unavailable');return false}
    audioContext??=new C();await audioContext.resume();
    if(audioContext.state!=='running')throw new Error('Browser blocked audio playback');
    audioEnabled=true;$('audio-error').hidden=true;audioStatus(muted?'Muted':'Enabled',muted?'':'enabled');return true
  }catch(error){audioEnabled=false;audioError(error);return false}
}
function warningTone(){
  if(muted||volume<=0)return;
  if(!audioContext||audioContext.state!=='running'){armAudio().then(ok=>{if(ok)warningTone()});return}
  try{const at=audioContext.currentTime+.01;
    for(let i=0;i<3;i++){const start=at+i*.26,o=audioContext.createOscillator(),g=audioContext.createGain();
      o.type='sawtooth';o.frequency.setValueAtTime(i===1?660:880,start);
      g.gain.setValueAtTime(.001,start);g.gain.linearRampToValueAtTime(Math.max(.001,.20*volume),start+.015);
      g.gain.setValueAtTime(Math.max(.001,.20*volume),start+.16);g.gain.exponentialRampToValueAtTime(.001,start+.23);
      o.connect(g);g.connect(audioContext.destination);o.start(start);o.stop(start+.24)}
    $('audio-error').hidden=true
  }catch(error){audioError(error)}
}
$('test-sound').addEventListener('click',async()=>{if(await armAudio()){const wasMuted=muted;muted=false;warningTone();muted=wasMuted;setMute(wasMuted)}});
$('mute-alerts').addEventListener('click',async()=>{if(muted)await armAudio();setMute(!muted)});

const animated=new Map();
function counter(id,value){const el=$(id),number=Math.max(0,Number(value)||0),from=Number(el.dataset.count||0);if(from===number)return;el.dataset.count=String(number);if(animated.has(id))cancelAnimationFrame(animated.get(id));const start=performance.now(),duration=420;function step(now){const t=Math.min(1,(now-start)/duration),v=Math.round(from+(number-from)*(1-(1-t)**3));el.textContent=v.toLocaleString();if(t<1)animated.set(id,requestAnimationFrame(step));else animated.delete(id)}animated.set(id,requestAnimationFrame(step))}
let graph=[],graphSession=null,lastRecord=null,lastRecordAt=null;
function graphPoint(s){if(s.session_id!==graphSession){graphSession=s.session_id;graph=[];lastRecord=null;lastRecordAt=null}
  if(!s.session_id)return;const records=Number(s.progress?.records||0),now=Date.now();
  if(lastRecord!==null&&records>=lastRecord&&now-lastRecordAt>=450){const rate=(records-lastRecord)*1000/(now-lastRecordAt);graph.push(Math.max(0,rate));if(graph.length>40)graph.shift()}
  lastRecord=records;lastRecordAt=now;
  $('traffic-empty').hidden=graph.length>0;
  if(!graph.length){$('traffic-line').setAttribute('points','');$('traffic-area').setAttribute('d','');return}
  const max=Math.max(1,...graph),pts=graph.map((v,i)=>[i*600/Math.max(1,graph.length-1),170-v/max*155]);
  $('traffic-line').setAttribute('points',pts.map(p=>p.join(',')).join(' '));
  $('traffic-area').setAttribute('d','M 0 180 L '+pts.map(p=>p.join(' ')).join(' L ')+' L 600 180 Z')}
function protocolChart(counts){const tcp=counts.TCP||0,udp=counts.UDP||0,icmp=counts.ICMP||0,total=tcp+udp+icmp;
  $('protocol-total').textContent=total.toLocaleString();$('protocol-tcp').textContent=tcp.toLocaleString();$('protocol-udp').textContent=udp.toLocaleString();$('protocol-icmp').textContent=icmp.toLocaleString();
  const a=total?tcp/total*100:0,b=total?(tcp+udp)/total*100:0;
  $('protocol-donut').style.background=total?`conic-gradient(#40a9ff 0% ${a}%,#8978fa ${a}% ${b}%,#f3bb5b ${b}% 100%)`:'#253b53'}
let recentEvents=[],lastActivitySignature='';
function activity(){const query=$('activity-search').value.trim().toLowerCase(),filter=$('activity-filter').value;
  const rows=recentEvents.slice(-100).reverse().filter(e=>(filter==='all'||e.classification===filter)&&(!query||[e.source,e.destination,e.protocol,e.classification].some(v=>String(v||'').toLowerCase().includes(query))));
  const signature=JSON.stringify(rows);if(signature===lastActivitySignature)return;lastActivitySignature=signature;
  const body=$('live-activity'),scroller=$('activity-scroll'),prior=scroller.scrollTop,atTop=prior<25;body.replaceChildren();
  if(!rows.length){const tr=make('tr');const td=make('td',recentEvents.length?'No matching activity.':'No packet windows yet.','empty-cell');td.colSpan=6;tr.append(td);body.append(tr)}
  for(const e of rows){const tr=make('tr');const time=Number(e.window_start_ns);const values=[Number.isFinite(time)?new Date(time/1e6).toLocaleTimeString():'—',e.source||'—',e.destination||'—',e.protocol||'—',Number(e.packets||0).toLocaleString()];for(const value of values)tr.append(make('td',value));const cell=make('td');cell.append(make('span',e.classification||'unknown','status '+(e.classification||'unknown')));tr.append(cell);body.append(tr)}
  scroller.scrollTop=atTop?0:prior}
$('activity-search').addEventListener('input',activity);$('activity-filter').addEventListener('change',activity);
let lastAlerts='',lastSessions='',seenAlerts=new Set(),lastSession=null,polling=false;
function renderLive(s){const phase=s.phase||'unavailable';$('live-phase').textContent=phase==='running'?'Monitoring active':phase==='complete'?'Monitoring complete':phase==='error'?'Sensor error':phase==='unavailable'?'Sensor unavailable':'Ready to monitor';
  $('live-interface').textContent=s.interface?`Interface: ${s.interface} · ${s.method==='rule'?'Rule detection':'Native ML'}`:'Interface unavailable';
  $('sidebar-state').textContent=phase==='running'?'Monitoring':phase==='error'?'Error':'Standby';
  $('sidebar-state').previousElementSibling.classList.toggle('active',phase==='running');
  $('topbar-status').lastElementChild.textContent=phase==='running'?'Monitoring':phase==='error'?'Attention required':'Standby';
  $('topbar-status').firstElementChild.classList.toggle('active',phase==='running');$('monitor-pulse').classList.toggle('running',phase==='running');
  $('start-monitor').disabled=['running','starting','stopping','unavailable'].includes(phase);$('stop-monitor').disabled=!['running','starting'].includes(phase);
  $('live-error').hidden=!s.error;$('live-error').textContent=s.error||'';
  counter('stat-packets',s.progress?.records||0);counter('stat-normal',s.class_counts?.normal||0);counter('stat-suspicious',s.class_counts?.suspicious||0);
  const cpu=s.cpu_one_core_percent??s.resource?.cpu_one_core_percent,ram=s.rss_kib??s.resource?.peak_rss_kib;
  $('stat-cpu').textContent=cpu==null?'—':cpu.toFixed(1)+'% CPU';$('stat-ram').textContent=ram==null?'—':(ram/1024).toFixed(2)+' MiB';
  $('capture-health').textContent=s.progress?.coverage_lost?'Coverage lost':`${s.progress?.reported_drops??0} reported drops`;
  $('alert-count').textContent=`${s.alert_count??0} alerts`;recentEvents=s.recent||[];activity();protocolChart(s.protocol_packets||{});graphPoint(s);
  const summary=s.summary;$('coverage-details').replaceChildren();if(summary){const dl=make('dl');for(const [label,value] of [['Records',summary.records],['Decoded',summary.decoded??'—'],['Windows',summary.rows],['Excluded',summary.unknown?.excluded??'—'],['Rejected',summary.unknown?.rejected??'—'],['Reported loss',summary.reported_lost??'—'],['Complete input',summary.input_complete??'unknown']]){const row=make('div');row.append(make('dt',label),make('dd',String(value)));dl.append(row)}$('coverage-details').append(dl)}}
function renderHistory(h,session){const alerts=h.alerts||[],sessions=h.sessions||[];
  if(session&&session!==lastSession)lastSession=session;
  // Existing history at page load is silent; new alerts for the active session sound once.
  let newActiveAlert=false;
  for(const a of alerts){if(!seenAlerts.has(a.id)){seenAlerts.add(a.id);if(monitorArmed&&a.session_id===session)newActiveAlert=true}}
  if(newActiveAlert)warningTone();
  const alertSignature=JSON.stringify(alerts);if(alertSignature!==lastAlerts){lastAlerts=alertSignature;$('live-alerts').replaceChildren();
    if(!alerts.length)$('live-alerts').append(make('p','No alerts in the latest sessions.','empty-state'));
    for(const a of alerts.slice(-20).reverse()){const row=make('div',undefined,'event-row '+a.status);const left=a.source||(a.endpoint_a?`${a.endpoint_a}:${a.port_a??'?'}`:'Endpoint unavailable'),right=a.destination||(a.endpoint_b?`${a.endpoint_b}:${a.port_b??'?'}`:'Endpoint unavailable');
      row.append(make('strong',`${left} → ${right}`),make('span',a.rule_id?`${a.protocol} · ${a.rule_id.replaceAll('_',' ')} · ${a.packets} packets · ${a.status}`:`Model score ${(100*a.probability).toFixed(1)}% · ${a.status}`),make('small',new Date(a.created*1000).toLocaleString()));$('live-alerts').append(row)}}
  const sessionSignature=JSON.stringify(sessions);if(sessionSignature!==lastSessions){lastSessions=sessionSignature;$('live-sessions').replaceChildren();if(!sessions.length)$('live-sessions').append(make('p','No recorded sessions.','empty-state'));for(const s of sessions.slice(0,10)){const row=make('div',undefined,'event-row');row.append(make('strong',`${new Date(s.started*1000).toLocaleString()} · ${s.interface} · ${s.state}`),make('small',`${s.records} packets · ${s.rows} results · ${s.reported_drops} reported drops${s.error?' · '+s.error:''}`));$('live-sessions').append(row)}}}
async function pollLive(){if(polling)return;polling=true;try{const [live,history]=await Promise.all([fetch('/api/live'),fetch('/api/history')]);if(!live.ok||!history.ok)throw new Error('Live status unavailable');const s=await live.json(),h=await history.json();renderLive(s);renderHistory(h,s.session_id)}catch(error){$('live-error').textContent=error.message;$('live-error').hidden=false}finally{polling=false}}
async function control(action){$('start-monitor').disabled=true;$('stop-monitor').disabled=true;try{const response=await fetch('/api/'+action,{method:'POST'}),data=await response.json();if(!response.ok)throw new Error(data.error||'Sensor control failed');await pollLive()}catch(error){$('live-error').textContent=error.message;$('live-error').hidden=false;await pollLive()}}
$('start-monitor').addEventListener('click',()=>{monitorArmed=true;armAudio();control('start')});
$('stop-monitor').addEventListener('click',()=>control('stop'));
pollLive();setInterval(pollLive,1000);
