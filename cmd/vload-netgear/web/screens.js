'use strict';
let profileGroups={groups:[{id:'default',name:'Ungrouped'}],members:{}},profileRows=[],selectedGroup='default',activity=[],lastActivityState='';
const trialControls=['rsc-status','rsc-arm','rsc-cancel'];
$('board-check').addEventListener('click',async ()=>{
 try{const info=await api('board');$('board-result').textContent=[info.result,info.geometry].join('\n');}
 catch(e){$('board-result').textContent=e.message;}
});
function clearRSC(){
 $('board-result').textContent='';
 $('rsc-arm').hidden=$('rsc-cancel').hidden=true;
 $('rsc-message').textContent='';
}
$('logout').addEventListener('click',clearRSC);
for(const id of trialControls)$(id).onclick=async()=>{
 const op=id.slice(4);
 if(op==='arm'&&!confirm('Request TCP receive coalescing for the next boot? Cellular data may fail during that boot. Reboot again to return to the original configuration.'))return;
 trialControls.forEach(k=>$(k).disabled=true);
 clearRSC();
 try{
  const {state,boot_error}=await (op==='status'?api('rsc'):api('rsc?'+op,{method:'POST',headers:{'X-Vload-Trial':'one-boot'}}));
  const states={
   stock:'Stock configuration verified.',
   runtime:'Live modem configuration verified. The trial will preserve other settings.',
   armed:'Scheduled for the next manual reboot. You can cancel before rebooting.',
   enabled:'Both TCP coalescing flags already read 1. Check RMNET counters to verify activity.',
   overlay:'Temporary configuration mounted. Check RMNET counters during a download. Reboot to restore the previous file.',
   marker:'Cannot inspect the pending request on persistent storage.',
   absent:'Modem configuration file missing.',
   denied:'Permission denied reading modem configuration.',
   file:'Unexpected configuration file type or size.',
   read:'Could not finish reading the modem file.',
   xml:'The modem file failed XML validation.',
   layout:'Unsupported modem configuration structure.',
   duplicate:'Duplicate target or coalescing entry. Trial blocked.',
   value:'Unexpected coalescing value. Trial blocked.',
   missing:'Expected Prairie and Olympic coalescing entries were not both found.'
  };
  const reasons={marker:'Invalid request file',consume:'Request removal failed',read:'Configuration unreadable at boot',changed:'Configuration changed after scheduling',invalid:'Configuration failed validation',write:'Could not create temporary file',label:'Could not preserve file label',verify:'Temporary file verification failed',mount:'Temporary mount failed',displaced:'Temporary configuration is no longer mounted'};
  $('rsc-message').textContent=(states[state]||'Unknown configuration status.')+(reasons[boot_error]?' Last boot trial failed. '+reasons[boot_error]+'.':'');
  $('rsc-arm').hidden=!['stock','runtime'].includes(state);
  $('rsc-cancel').hidden=state!=='armed';
 }catch(e){$('rsc-message').textContent=e.message;}
 finally{trialControls.forEach(k=>$(k).disabled=false);}
};
let lastRMNET;
function resetRMNET(){lastRMNET=null;$('hw-result').textContent='';}
$('hw-stats').onclick=async()=>{
 const b=$('hw-stats'),out=$('hw-result');b.disabled=true;
 try{
  const {counters:c}=await api('batching?hw-stats',{method:'POST'});
  if(!c){resetRMNET();out.textContent='A single active cellular interface is required.';return;}
  const old=lastRMNET;lastRMNET=c;
  if(!old||old.ifindex!==c.ifindex||Number(c.rx_bytes)<Number(old.rx_bytes)||Number(c.rx_packets)<Number(old.rx_packets)){
   out.textContent='Baseline saved. Read again during a download to see changes.';return;
  }
  const lines=[];
  for(const [key,label] of Object.entries({rx_bytes:'RX bytes',rx_packets:'RX packets',rx_dropped:'RX drops',tcp_bytes:'Coalesced TCP bytes',tcp_frames:'Coalesced TCP frames',coal_rx:'Coalescing packets',coal_errors:'Checksum errors',reconstructed:'Reconstructed packets'})){
   const diff=Number(c[key])-Number(old[key]);
   if(Number.isSafeInteger(diff)&&diff>=0)lines.push(label+' '+diff.toLocaleString());
  }
  if(c.tcp_bytes===undefined)lines.push('Driver TCP counters unavailable');
  out.textContent='Since previous reading / '+lines.join(' / ');
 }catch(e){out.textContent=e.message;}finally{b.disabled=false;}
};
function resetBatch(){resetRMNET();for(const prefix of ['hw-','wifi-','tx-','batch-']){
 $(prefix+'enable').hidden=$(prefix+'restore').hidden=true;
 $(prefix+'state').textContent='';
}}
$('logout').addEventListener('click',resetBatch);
for(const prefix of ['hw-','wifi-','tx-','batch-'])for(const operation of ['check','enable','restore']){
 $(prefix+operation).onclick=async()=>{
  const controls=['check','enable','restore'].map(k=>$(prefix+k));
  controls.forEach(b=>b.disabled=true);
  try{
   const {state,ports}=await api('batching?'+(prefix==='batch-'?'':prefix)+operation,{method:'POST'});
   if(prefix==='hw-'&&operation!=='check')resetRMNET();
   const labels={on:'Already enabled by the router.',off:'Off. Retry after traffic starts.','on-fixed':'Enabled by the driver.','off-fixed':'Disabled by the driver.',testing:'Enabled for this VPN session.',restored:'Original state restored.',unavailable:'No eligible active interface detected.',ambiguous:'Multiple matching interfaces detected. No change made.',unsupported:'Unsupported by this driver.'};
   const values=ports?Object.values(ports):[state];
   $(prefix+'enable').hidden=!values.includes('off');
   $(prefix+'restore').hidden=!values.includes('testing');
   $(prefix+'state').textContent=ports?(Object.entries(ports).map(([name,value])=>name+' - '+labels[value]).join('  ')||'No eligible active Wi-Fi interface reported.'):labels[state];
  }catch(e){if(operation!=='check')$(prefix+'restore').hidden=false;$(prefix+'state').textContent=e.message;}
  finally{controls.forEach(b=>b.disabled=false);}
 };
}
let pacePending=false;
function showPacing(on){
 const button=$('pace-toggle');
 if(button.dataset.on!==String(on)) $('pace-message').textContent='';
 button.dataset.on=String(on);
 button.textContent=on?'Disable pacing':'Enable pacing';
 button.disabled=pacePending;
}
$('pace-toggle').onclick=async()=>{
 if(pacePending)return;
 pacePending=true;
 const button=$('pace-toggle');
 button.disabled=true;
 try{
  const result=await api('cpu-pacing?'+(button.dataset.on==='true'?'off':'on'),{method:'POST'});
  showPacing(result.cpu_pacing);
  $('pace-message').textContent=result.cpu_pacing?'Automatic pacing enabled.':'Pacing disabled until the next VPN start.';
 }catch(e){$('pace-message').textContent=e.message;}
 finally{pacePending=false;button.disabled=false;}
};
function updateRouterScreens(s){
 if(!pacePending && typeof s.cpu_pacing==='boolean')showPacing(s.cpu_pacing);

 $('batch-panel').hidden=!s.transparent_running;
 if(!s.transparent_running)resetBatch();
 const state=[!!s.proxy_running,!!s.transparent_running,!!s.cleanup_required].join('/');
 if(state!==lastActivityState){lastActivityState=state;
 if(s.transparent_running) for(const key of ['hw-','wifi-','tx-','batch-']) $(key+'check').click();
 activity.push(new Date().toLocaleTimeString()+'  '+(s.cleanup_required?'Network cleanup required':s.transparent_running?'LAN sharing active':s.proxy_running?'Explicit proxy running':'Stopped'));activity=activity.slice(-100);}
 $('activity-log').textContent=activity.join('\n');
 const limit=value=>{const parts=(value||'').trim().split(/\s+/);return parts.length===3&&Number(parts[2])>0?(Number(parts[2])/1048576).toFixed(1)+' MiB':'Not reported';};
 const percent=n=>Number.isFinite(n)?n+'%':'Waiting for samples';
 $('tool-status').replaceChildren();for(const[label,value]of [['Version',s.version||'Unknown'],['Proxy',s.proxy_running?'Running':'Stopped'],['Wi-Fi / Ethernet sharing',s.transparent_running?'Active':'Inactive'],['Auto Connect',s.autostart?'On':'Off'],['Bulk TCP pacing',s.cpu_pacing?'Automatic':'Off'],['Router CPU busy',percent(s.cpu?.busy)],['VPN core CPU',s.proxy_running?percent(s.cpu?.core):'Stopped'],['Kernel system CPU',percent(s.cpu?.system)],['Soft IRQ CPU',percent(s.cpu?.softirq)],['Hardware IRQ CPU',percent(s.cpu?.irq)],['CPU frequency',Number(s.cpu_khz)>0?Math.round(Number(s.cpu_khz)/1000)+' MHz':'Not reported'],['TCP receive limit',limit(s.tcp_rmem)+(s.transparent_running && limit(s.tcp_rmem)==='1.0 MiB'?' (4 MiB target not active)':'')],['TCP send limit',limit(s.tcp_wmem)],['Kernel TCP algorithms',s.tcp_congestion_available||'Not reported']]){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=value;$('tool-status').append(dt,dd);}
}
async function refreshScreenStatus(){try{showStatus(await api('status'));notice('Status updated.');}catch(e){notice(e.message);}}
$('logs-update').onclick=refreshScreenStatus;$('tools-refresh').onclick=refreshScreenStatus;
$('profile-search-toggle').onclick=()=>{$('profile-search').hidden=!$('profile-search').hidden;if(!$('profile-search').hidden)$('profile-search').focus();};
$('profile-search').addEventListener('input',filterProfileCards);
function filterProfileCards(){const search=$('profile-search').value.toLocaleLowerCase();for(const card of $('profile-cards').children)if(card.dataset.profileId)card.hidden=!card.dataset.profileName.toLocaleLowerCase().includes(search)||(profileGroups.members[card.dataset.profileId]||'default')!==selectedGroup;}
function renderGroups(){
 if(!profileGroups.groups.some(g=>g.id===selectedGroup))selectedGroup='default';
 $('group-filter').replaceChildren(...profileGroups.groups.map(g=>{const o=document.createElement('option');o.value=g.id;o.textContent=g.name;return o;}));$('group-filter').value=selectedGroup;
 $('group-list').replaceChildren();
 for(const g of profileGroups.groups){
  const card=document.createElement('article');card.className='group-card';const h=document.createElement('h3');h.textContent=g.name;const info=document.createElement('p');info.textContent=profileRows.filter(p=>(profileGroups.members[p.id]||'default')===g.id).length+' profiles';card.append(h,info);
  const button=(name,action)=>{const b=document.createElement('button');b.type='button';b.className='secondary';b.textContent=name;b.onclick=action;card.append(b);};
  button('Open',()=>{selectedGroup=g.id;$('group-filter').value=g.id;filterProfileCards();showPage('configuration');});
  button('Edit',()=>editGroup(g));
  if(g.id!=='default')button('Delete',async()=>{if(!confirm('Delete this group? Its profiles will move to Ungrouped.'))return;const next=structuredClone(profileGroups);next.groups=next.groups.filter(x=>x.id!==g.id);for(const[id,group]of Object.entries(next.members))if(group===g.id)delete next.members[id];await saveGroups(next);});
  $('group-list').append(card);
 }
 filterProfileCards();
}
async function saveGroups(next){try{await api('groups',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(next)});await refreshNativeProfiles();notice('Groups saved.');return true;}catch(e){notice(e.message);return false;}}
function groupDialog(title,input,save){const dialog=document.createElement('dialog');dialog.className='preference-dialog';const form=document.createElement('form'),h=document.createElement('h2');h.textContent=title;form.append(h,input);input.setAttribute('aria-label',title);const actions=document.createElement('div');actions.className='actions';const cancel=document.createElement('button'),ok=document.createElement('button');cancel.type='button';cancel.textContent='Cancel';ok.type='submit';ok.textContent='OK';actions.append(cancel,ok);form.append(actions);dialog.append(form);document.body.append(dialog);const close=()=>{dialog.close();dialog.remove();};cancel.onclick=close;dialog.oncancel=e=>{e.preventDefault();close();};form.onsubmit=async e=>{e.preventDefault();ok.disabled=true;try{if(await save(input.value))close();}finally{ok.disabled=false;}};dialog.showModal();input.focus();}
function editGroup(group){const input=document.createElement('input');input.maxLength=64;input.required=true;input.value=group?.name||'';groupDialog('Group Name',input,async name=>{name=name.trim();if(!name)return false;const next=structuredClone(profileGroups);if(group)next.groups.find(g=>g.id===group.id).name=name;else next.groups.push({id:crypto.randomUUID().replaceAll('-',''),name});return saveGroups(next);});}
$('group-add').onclick=()=>editGroup();
$('group-filter').onchange=()=>{selectedGroup=$('group-filter').value;filterProfileCards();};
function moveProfileToGroup(id){const input=document.createElement('select');for(const g of profileGroups.groups){const o=document.createElement('option');o.value=g.id;o.textContent=g.name;input.append(o);}input.value=profileGroups.members[id]||'default';groupDialog('Move to group',input,group=>{const next=structuredClone(profileGroups);next.members[id]=group;return saveGroups(next);});}
async function assignNewProfileGroup(id){if(selectedGroup==='default')return;const next=structuredClone(profileGroups);next.members[id]=selectedGroup;await api('groups',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(next)});}
$('logout').addEventListener('click',()=>{activity=[];lastActivityState='';profileRows=[];profileGroups={groups:[{id:'default',name:'Ungrouped'}],members:{}};selectedGroup='default';$('group-list').replaceChildren();$('activity-log').textContent='';$('tool-status').replaceChildren();$('profile-search').value='';});
