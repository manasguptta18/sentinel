const $=id=>document.getElementById(id), make=(tag,text,cls)=>{const x=document.createElement(tag);if(text!==undefined)x.textContent=text;if(cls)x.className=cls;return x};
let meta=null,inputs=new Map(),revision=0;
const pct=v=>(100*v).toFixed(2)+'%';
function renderFields(){for(const f of meta.fields){const wrap=make('div',undefined,'field'),label=make('label',f.name),input=make('input'),unit=make('span',f.unit,'unit'),help=make('small',f.description);input.id='f-'+f.key;label.htmlFor=input.id;input.type='number';input.step='any';input.required=true;input.min='0';input.addEventListener('input',()=>{revision++;$('result').hidden=true;$('empty').hidden=false});wrap.append(label,unit,input,help);$('fields').append(wrap);inputs.set(f.key,input)}}
function loadExample(ex){revision++;for(const [name,input] of inputs)input.value=ex.features[name];$('result').hidden=true;$('empty').hidden=false;$('error').hidden=true;$('example-note').textContent=`Original label: ${ex.ground_truth}. Curated development example; not an accuracy estimate.`}
function renderExamples(){for(const ex of meta.examples){const label=ex.id==='missed_ssh'?'Missed SSH case':ex.id==='hulk'?'Malicious Hulk':'Normal flow';const button=make('button',label);button.type='button';button.addEventListener('click',()=>loadExample(ex));$('examples').append(button)}loadExample(meta.examples[0])}
function metric(label,value,scope){const card=make('div',undefined,'metric');card.append(make('span',label),make('strong',value),make('small',scope));$('metrics').append(card)}
function renderEvidence(){const o=meta.optimization,b=meta.benchmark.results,selected=o.candidates.tree_pruned,base=meta.optimization.reference_bytes;metric('Validation recall',pct(selected.scores.validation.recall),'Grouped development sessions');metric('Validation false positives',pct(selected.scores.validation.fpr),'Grouped development sessions');metric('Serialized model reduction',pct(1-selected.artifact_bytes/base),'4,084 B vs 7,115,210 B');metric('Native peak process RAM',(b.native_tree.median.peak_rss_kib/1024).toFixed(2)+' MiB','Cloud validation benchmark');$('bench-note').textContent=`Identical 65,536-score warm batch: native ${(b.native_tree.median.rows_per_s/1e6).toFixed(2)}M rows/s; Python 500-tree forest ${(b.forest500_nine.median.rows_per_s/1e3).toFixed(1)}k rows/s. Loading, CSV parsing, capture and this browser are excluded from timed inference.`;if(meta.shadow_summary){const s=meta.shadow_summary;$('coverage-text').textContent='Operator-supplied shadow summary for a separate capture run.';for(const [name,value] of [['Captured records',s.records],['Scored segments',s.rows],['Peak flow slots',s.peak_flows],['Reported loss',s.reported_lost],['Coverage lost',String(s.coverage_lost)],['Unknown observations',Object.values(s.unknown).reduce((a,b)=>a+b,0)]]){const row=make('div');row.append(make('dt',name),make('dd',String(value)));$('coverage-details').append(row)}}}
$('feature-form').addEventListener('submit',async event=>{event.preventDefault();if(!meta||!event.target.reportValidity())return;const features={};for(const [name,input] of inputs)features[name]=Number(input.value);const version=revision;$('run').disabled=true;$('run').textContent='Running native model…';$('error').hidden=true;try{const response=await fetch('/api/predict',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({features})});const value=await response.json();if(version!==revision)return;if(!response.ok)throw new Error(value.error||'Classification failed');$('empty').hidden=true;$('result').hidden=false;const badge=$('classification');badge.textContent=value.classification;badge.className='badge '+value.classification;$('probability').textContent=pct(value.probability);$('meter').value=value.probability;$('process-time').textContent=value.native_process_ms.toFixed(3)+' ms';$('batch-time').textContent=meta.benchmark.results.native_tree.median.ns_per_row.toFixed(1)+' ns/row'}catch(error){if(version===revision){$('error').textContent=error.message;$('error').hidden=false}}finally{$('run').disabled=false;$('run').textContent='Run native classification →'}});
(async()=>{try{const response=await fetch('/api/meta');if(!response.ok)throw new Error('Dashboard metadata unavailable');meta=await response.json();renderFields();renderExamples();renderEvidence()}catch(error){$('error').textContent=error.message;$('error').hidden=false;$('run').disabled=true}})();

// Live controls use only the configured local sensor. History is bounded on the server.
let lastAlertId=0,historyLoaded=false,polling=false,audioContext=null;
let muted=localStorage.getItem('sentinel-muted')==='1';
function armAudio(){try{audioContext??=new (window.AudioContext||window.webkitAudioContext)();audioContext.resume()}catch(_){/* Visible alerts continue. */}}
function setMute(value){muted=value;localStorage.setItem('sentinel-muted',value?'1':'0');$('mute-alerts').textContent=value?'Unmute sound':'Mute sound';$('mute-alerts').setAttribute('aria-pressed',String(value))}
setMute(muted);
function beep(){
  if(muted)return;
  try{audioContext??=new (window.AudioContext||window.webkitAudioContext)();audioContext.resume();const o=audioContext.createOscillator(),g=audioContext.createGain();o.type='sine';o.frequency.value=740;g.gain.setValueAtTime(.08,audioContext.currentTime);g.gain.exponentialRampToValueAtTime(.001,audioContext.currentTime+.27);o.connect(g).connect(audioContext.destination);o.start();o.stop(audioContext.currentTime+.28)}catch(_){/* Visible alert remains available. */}
}
$('mute-alerts').addEventListener('click',()=>{if(muted)armAudio();setMute(!muted)});
function stat(label,value){const card=make('div',undefined,'metric');card.append(make('span',label),make('strong',String(value)));$('live-stats').append(card)}
function renderLive(s){
  $('live-phase').textContent=s.phase==='unavailable'?'Interface not configured':`Sensor: ${s.phase}`;
  $('live-phase').className=s.phase;
  $('live-interface').textContent=s.interface?`Capture interface: ${s.interface} · ${s.method==='rule'?'transparent rules':'frozen ML'} · session ${s.session_id||'not started'}`:'Sensor unavailable';
  $('start-monitor').disabled=['running','starting','stopping','unavailable'].includes(s.phase);
  $('stop-monitor').disabled=!['running','starting'].includes(s.phase);
  $('live-error').hidden=!s.error;$('live-error').textContent=s.error||'';
  const p=s.progress||{};$('live-stats').replaceChildren();
  stat('Captured records',p.records??'—');stat(s.method==='rule'?'Packet windows':'Completed flows',p.rows??'—');stat('Reported drops',p.reported_drops??'—');
  const cpu=s.cpu_one_core_percent??s.resource?.cpu_one_core_percent;
  const ram=s.rss_kib??s.resource?.peak_rss_kib;
  stat('Sensor CPU',cpu==null?'—':cpu.toFixed(1)+'% of one core'+(s.rss_kib==null?' average':''));
  stat('Sensor RAM',ram==null?'—':(ram/1024).toFixed(2)+' MiB'+(s.rss_kib==null?' peak':''));
  stat('Coverage',p.coverage_lost?'Lost / invalid':'No reported loss');
  $('alert-count').textContent=`${s.alert_count??0} alerts this session`;
  $('live-activity').replaceChildren();
  if(!(s.recent||[]).length)$('live-activity').append(make('p','No packet windows yet.'));
  for(const event of (s.recent||[]).slice(-30).reverse()){
    const row=make('div',undefined,'event-row '+event.classification);
    row.append(make('strong',`${event.classification.toUpperCase()} · ${event.protocol} · ${event.source} → ${event.destination}`),
               make('span',`${event.packets} packets · ${event.ip_bytes} IP bytes · ${event.rule_id||'no rule match'} · confidence ${event.confidence==null?'not available':pct(event.confidence)}`),
               make('small',new Date(event.window_start_ns/1e6).toLocaleString()));
    $('live-activity').append(row);
  }
}
function renderHistory(h,phase){
  const alerts=h.alerts||[],sessions=h.sessions||[];
  const newest=alerts.reduce((n,a)=>Math.max(n,a.id),0);
  if(historyLoaded&&newest>lastAlertId&&phase==='running')beep();
  lastAlertId=Math.max(lastAlertId,newest);historyLoaded=true;
  $('live-alerts').replaceChildren();
  if(!alerts.length)$('live-alerts').append(make('p','No alerts in the latest sessions.'));
  for(const a of alerts.slice(-20).reverse()){
    const row=make('div',undefined,'event-row '+a.status);
    const left=a.source|| (a.endpoint_a?`${a.endpoint_a}:${a.port_a??'?'}`:'Endpoint unavailable');
    const right=a.destination|| (a.endpoint_b?`${a.endpoint_b}:${a.port_b??'?'}`:'Endpoint unavailable');
    row.append(make('strong',`${left} → ${right}`),make('span',a.rule_id?`${a.protocol} · ${a.rule_id} · ${a.packets} packets · confidence unavailable · ${a.status}`:`Model score ${(100*a.probability).toFixed(1)}% · ${a.status}`),
               make('small',`${new Date(a.created*1000).toLocaleString()} · session ${a.session_id.slice(0,8)}`));
    $('live-alerts').append(row);
  }
  $('live-sessions').replaceChildren();
  if(!sessions.length)$('live-sessions').append(make('p','No recorded sessions.'));
  for(const s of sessions.slice(0,10)){
    const row=make('div',undefined,'event-row');
    row.append(make('span',`${new Date(s.started*1000).toLocaleString()} · ${s.interface} · ${s.state}`),
               make('small',`${s.records} packets · ${s.rows} result rows · ${s.reported_drops} reported drops${s.error?' · '+s.error:''}`));
    $('live-sessions').append(row);
  }
}
async function pollLive(){if(polling)return;polling=true;try{
  const [live,history]=await Promise.all([fetch('/api/live'),fetch('/api/history')]);
  if(!live.ok||!history.ok)throw new Error('Live status unavailable');
  const s=await live.json();renderLive(s);renderHistory(await history.json(),s.phase);
}catch(error){$('live-error').textContent=error.message;$('live-error').hidden=false}finally{polling=false}}
async function control(action){$('start-monitor').disabled=true;$('stop-monitor').disabled=true;try{
  const response=await fetch('/api/'+action,{method:'POST'}),data=await response.json();
  if(!response.ok)throw new Error(data.error||'Sensor control failed');
  await pollLive();
}catch(error){$('live-error').textContent=error.message;$('live-error').hidden=false;await pollLive()}}
$('start-monitor').addEventListener('click',()=>{if(!muted)armAudio();control('start')});
$('stop-monitor').addEventListener('click',()=>control('stop'));
pollLive();setInterval(pollLive,1000);
