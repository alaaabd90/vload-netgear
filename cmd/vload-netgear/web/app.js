'use strict';
let token = '';
let sessionEpoch=0;
let connectionBusy=false;
let selectedLocked=false;
let poll = null;
let editorSettings = {};
let activationReady = false;
let latestStatus = null;
const $ = id => document.getElementById(id);
function notice(s) { $('notice').textContent = s; }
function showStatus(s) {
 latestStatus=s;if(typeof updateRouterScreens==='function')updateRouterScreens(s);
 if($('running-settings')){
  const active=s.active_routing_settings;
  $('running-settings').textContent=s.proxy_running&&active?'Running: FakeDNS '+(active.fake_dns?'on':'off')+' / '+({'static-quic':'Static QUIC Port Match',off:'sniffing off',routing:'sniff for routing',destination:'sniff for destination'}[active.traffic_sniffing]||active.traffic_sniffing)+'. Saved changes apply after Stop and Start.':s.proxy_running?'Running settings were not reported by this manager.':'Saved routing preferences apply on the next Start.';
 }
 $('blocker').textContent=s.transparent_running?'Wi-Fi and Ethernet: LAN IPv4 traffic is routed through Vload. Forwarded IPv6 is blocked.':s.proxy_running&&s.proxy_endpoint?.startsWith('127.0.0.1:')?'Router only. Wi-Fi and Ethernet devices are not automatically using this proxy. Choose Wi-Fi/Ethernet sharing in Settings for your next connection.':s.proxy_running?'Explicit proxy mode. Devices must use this proxy address in their own settings.':'Select a profile, then Start. Wi-Fi/Ethernet sharing is the default. Connection mode can be changed in Settings.';

 if($('kernel-capabilities'))$('kernel-capabilities').textContent=s.tcp_congestion_available?'Kernel TCP algorithms: '+s.tcp_congestion_available+'. Default: '+s.tcp_congestion_default+'. '+(s.tcp_congestion_available.split(/\s+/).includes('bbr')?'BBR is available.':'TCP BBR is unavailable; the kernel keeps its existing algorithm. QUIC BBR is separate.'):'Kernel TCP capability not reported by this manager.';
 $('connection-state').textContent = s.transparent_running ? 'Wi-Fi / Ethernet sharing' : s.proxy_running ? 'Proxy running' : 'Stopped';
 $('proxy-endpoint').textContent = s.proxy_endpoint || s.last_error || '';
 $('connect').disabled = connectionBusy || !activationReady || !s.core_integrated || s.proxy_running || s.cleanup_required;
 $('disconnect').disabled = connectionBusy || (!s.proxy_running && !s.cleanup_required);
 $('autostart').checked = s.autostart;
 $('lan-mode').disabled = !s.transparent_available;
 const mode=s.upstream_mode||'netgear';
 $('upstream-panel').hidden=!activationReady;
 $('upstream-label').textContent=({direct:'Full passthrough',netgear:'Netgear VPN'})[mode];
 for(const m of ['direct','netgear'])$('mode-'+m).disabled=connectionBusy||m===mode;
 if(mode==='direct'){$('connect').disabled=true;$('connection-state').textContent='SIM passthrough';$('blocker').textContent='Netgear VPN paused. Devices connected directly use the SIM without VPN.';}
 $('locked-lan-mode').disabled=connectionBusy||!s.transparent_available||s.proxy_running||s.cleanup_required;
}
function assertSession(epoch){if(epoch!==sessionEpoch||!token)throw Error('Dashboard session changed. Sign in again.');}
async function api(path, options = {}) {
 const epoch=sessionEpoch;
 const response = await fetch('/api/' + path, { ...options, headers: { Authorization: 'Bearer ' + token, ...(options.headers || {}) } });
 assertSession(epoch);
 if (!response.ok) {const message=await response.text();assertSession(epoch);throw new Error(response.status === 401 ? 'Session expired. Sign in again.' : message);}
 const result=await response.json();assertSession(epoch);return result;
}
function showSaved(saved){
 selectedLocked=!!saved.profile?.locked_import;
 $('selected-profile').textContent=saved.exists?'Selected for Start: '+saved.profile.name+(selectedLocked?' (locked)':''):'No saved profile selected.';
 $('locked-lan-mode').hidden=!selectedLocked;
}
function loadSavedEditor(saved){
 showSaved(saved);if(typeof clearNativeEditor==='function')clearNativeEditor();editorSettings={};settingsSnapshot='';settingsFieldsSnapshot='';
 for(const id of ['outbound-settings','global-settings','setting-server','setting-port'])$(id).value='';$('outbound-select').replaceChildren();
 $('name').value=saved.exists?saved.profile.name:'';$('config').value='';
 if(saved.exists&&!selectedLocked){editorSettings=saved.profile.editor_settings||{};$('config').value=JSON.stringify(saved.profile.config,null,2);readSettings(true);}
}
async function openDashboard(){
 const identity = await api('identity'); showIdentity(identity);
 $('login').hidden=true;
 if(!identity.active){$('dashboard').hidden=true;notice('Complete first-use activation to import or start profiles.');return;}
 const [s,saved]=await Promise.all([api('status'),api('profile')]);
 $('target').textContent=s.target;$('firmware').textContent=s.firmware;$('blocker').textContent=s.blocked_by;
 $('features').replaceChildren(...s.features.map(text=>{const li=document.createElement('li');li.textContent=text;return li;}));
 showStatus(s);clearInterval(poll);const pollEpoch=sessionEpoch;
 poll=setInterval(async()=>{try{showStatus(await api('status'));}catch{if(pollEpoch!==sessionEpoch)return;clearInterval(poll);notice('Connection lost. Sign in again when the router is reachable.');}},3000);
 loadSavedEditor(saved);$('dashboard').hidden=false;notice('');if(typeof initializeNativeUI==='function')await initializeNativeUI();
}
$('login-form').addEventListener('submit',async e=>{
 e.preventDefault();
 const button=$('login-submit'),field=$('password'),feedback=$('login-feedback');
 if(button.disabled || !field.value)return;
 const epoch=++sessionEpoch,password=field.value;
 token='';button.disabled=true;field.disabled=true;
 button.textContent='Signing in...';feedback.textContent='Checking password. The first check can take several seconds.';notice('');
 const controller=new AbortController();
 const timer=setTimeout(()=>controller.abort(),30000);
 try{
  const response=await fetch('/api/login',{method:'POST',signal:controller.signal,headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',password})});
  if(epoch!==sessionEpoch)return;
  if(!response.ok){
   if(response.status===401)field.value='';
   throw Error(response.status===401?'Username or password not accepted.':response.status===429?await response.text():'Router login unavailable. Please retry.');
  }
  const result=await response.json();if(epoch!==sessionEpoch)return;
  token=result.session;field.value='';feedback.textContent='Opening dashboard...';
  await openDashboard();
  if(epoch===sessionEpoch)feedback.textContent='';
 }catch(e){
  if(epoch!==sessionEpoch)return;
  const message=token?'Signed in, but the dashboard could not load. Please retry.':e.name==='AbortError'?'Router timed out. Please retry.':e.message;
  if(token)$('logout').click();
  feedback.textContent=message;
 }finally{
  clearTimeout(timer);button.disabled=false;field.disabled=false;button.textContent='Open dashboard';
 }
});
$('lan-mode').addEventListener('click', () => {
 try {
  const config = JSON.parse($('config').value);
  config.inbounds = [{type:'tproxy',tag:'lan',listen:'127.0.0.1',listen_port:2080}];
  $('config').value = JSON.stringify(config,null,2);
  notice('LAN mode selected in the editor. Save the profile, select it from the list, then Start. IPv6 forwarding will be blocked while active; local networks remain direct; LAN DNS follows FakeDNS in Settings.');
 } catch {notice('Load or import a valid profile first.');}
});
$('logout').addEventListener('click', () => { const oldSession=token;if(oldSession)fetch('/api/logout',{method:'POST',headers:{Authorization:'Bearer '+oldSession}}).catch(()=>{}); ++sessionEpoch; clearInterval(poll); token = '';connectionBusy=false;selectedLocked=false;$('selected-profile').textContent='';$('locked-lan-mode').hidden=true; editorSettings={}; activationReady=false; $('identity-panel').hidden=true; $('profile-form').reset();$('name').value=''; $('dashboard').hidden = true; $('login').hidden = false; $('password-form').reset();notice('Dashboard locked. A running proxy continues until stopped.'); });
$('profile-form').addEventListener('submit', async e => {
 e.preventDefault();
 try { const config = JSON.parse($('config').value); const r = await api('profile', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({name: $('name').value, config, editor_settings:editorSettings}) }); showSaved({exists:true,profile:{name:$('name').value}});notice(r.result + '. ' + r.validation + '.'); }
 catch (e) { notice(e instanceof SyntaxError ? 'Invalid JSON. Check the configuration and try again.' : e.message); }
});
$('file').addEventListener('change', async e => {
 const epoch=sessionEpoch;const file = e.target.files[0]; if (!file) return;
 if (file.size > 950000) { notice('Choose a JSON file smaller than 950 KB.'); return; }
 try { const config = JSON.parse(await file.text());assertSession(epoch);editorSettings={}; $('config').value = JSON.stringify(config, null, 2); if (!$('name').value) $('name').value = file.name.replace(/\.json$/i, ''); notice('Imported into the editor. Save draft to keep it.'); }
 catch { notice('The selected file is not valid JSON.'); }
});
document.querySelectorAll('[data-preset]').forEach(button => button.addEventListener('click', async () => {
 if ($('config').value.trim() && !confirm('Replace the editor contents? Your saved draft will not change until you save.')) return;
 try {
  const presets = await (await fetch('/presets.json')).json();
  $('config').value = JSON.stringify(presets[button.dataset.preset], null, 2);
  $('name').value = button.dataset.preset === 'reality' ? 'VLESS Reality' : 'VLESS WebSocket + SNI';
  notice('Template loaded. Replace the example server, UUID, TLS identity and protocol fields before saving.');
 } catch { notice('Could not load template.'); }
}));
$('validate').addEventListener('click', async () => {
 $('validate').disabled = true;
 try { const r = await api('validate', {method:'POST'}); notice(r.message); }
 catch (e) { notice(e.message); }
 finally { $('validate').disabled = false; }
});
for (const [id, action] of [['connect','start'],['disconnect','stop']]) {
 $(id).addEventListener('click', async () => {
  if(connectionBusy)return;
  const epoch=sessionEpoch;
  connectionBusy=true;$('connect').disabled = true; $('disconnect').disabled = true;
  try {
   if(action==='start'){
    notice('Syncing router time with this device...');
    const unix_ms=Date.now();
    if(unix_ms<1704067200000 || unix_ms>=2145916800000)throw Error('Check the date and time on this device before starting.');
    const clock=await api('clock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({unix_ms})});
    assertSession(epoch);
    if(!Number.isFinite(clock.unix_ms)||Math.abs(clock.unix_ms-Date.now())>10000)throw Error('Clock sync failed. Check the time on this device and retry.');
    showClock(clock.unix_ms);notice('Starting VPN...');
   }
   const r=await api(action,{method:'POST'});notice(r.message);
  }
  catch(e) { if(epoch===sessionEpoch)notice(e.message); }
  finally { if(epoch===sessionEpoch){connectionBusy=false;try { showStatus(await api('status')); } catch { if(epoch===sessionEpoch && latestStatus)showStatus(latestStatus); }} }
 });
}
$('autostart').addEventListener('change', async () => {
 const enabled = $('autostart').checked; $('autostart').disabled = true;
 try { await api('startup', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({enabled})}); notice(enabled ? 'Saved profile will be attempted once after startup. A failed connection leaves the dashboard available.' : 'Automatic profile startup disabled.'); }
 catch(e) { $('autostart').checked = !enabled; notice(e.message); }
 finally { $('autostart').disabled = false; }
});
let library = {};
let settingsSnapshot = '';
let settingsFieldsSnapshot='';
function settingsFormValue(){return JSON.stringify(['setting-server','setting-port','outbound-settings','global-settings'].map(id=>$(id).value));}
const protocolNames = {reality:'VLESS Reality','ws-sni':'VLESS WebSocket + SNI',vless:'VLESS TLS',vmess:'VMess',trojan:'Trojan',shadowsocks:'Shadowsocks',anytls:'AnyTLS',hysteria:'Hysteria 1',hysteria2:'Hysteria 2',tuic:'TUIC',ssh:'SSH',socks:'SOCKS 5',http:'HTTP over TLS',snell:'Snell 4',shadowtls:'Shadowsocks over ShadowTLS 3'};
fetch('/presets.json').then(r=>{if(!r.ok)throw Error();return r.json();}).then(data=>{
 library=data;for(const key of Object.keys(data)){const o=document.createElement('option');o.value=key;o.textContent=protocolNames[key]||key;$('protocol-library').append(o);}
}).catch(()=>notice('Could not load protocol library. Native JSON import remains available.'));
function readSettings(reset=false,skipNative=false) {
 const c=JSON.parse($('config').value);if(!Array.isArray(c.outbounds)||!c.outbounds.length)throw Error('Load a configuration first.');
 const index=reset?0:Math.min(Number($('outbound-select').value)||0,c.outbounds.length-1);
 $('outbound-select').replaceChildren(...c.outbounds.map((v,i)=>{const o=document.createElement('option');o.value=String(i);o.textContent=(v.tag||String(i+1))+' ('+v.type+')';return o;}));
 $('outbound-select').value=String(index);const o={...c.outbounds[index]};$('setting-server').value=o.server||'';$('setting-port').value=o.server_port||'';delete o.server;delete o.server_port;
 $('outbound-settings').value=JSON.stringify(o,null,2);$('global-settings').value=JSON.stringify({...(c.dns?{dns:c.dns}:{}),...(c.route?{route:c.route}:{})},null,2);settingsSnapshot=$('config').value;settingsFieldsSnapshot=settingsFormValue();readSNI();if(!skipNative&&typeof renderProfileFields==='function')renderProfileFields(reset);
}
$('read-settings').addEventListener('click',()=>{try{readSettings();}catch(e){notice(e.message);}});
$('outbound-select').addEventListener('change',()=>{try{readSettings();}catch(e){notice(e.message);}});
$('load-protocol').addEventListener('click',()=>{
 const key=$('protocol-library').value;if(!library[key])return;
 if($('config').value.trim()&&!confirm('Replace the editor contents? The saved profile is unchanged until you save.'))return;
 editorSettings={};$('config').value=JSON.stringify(library[key],null,2);$('name').value=protocolNames[key]||key;readSettings(true);notice('Template loaded. Replace all example credentials and server settings, then save and check.');
});
$('add-mux').addEventListener('click',()=>{
 try{const o=JSON.parse($('outbound-settings').value);if(!['vless','vmess','trojan','shadowsocks'].includes(o.type))throw Error('Use protocol-native multiplexing for this protocol.');o.multiplex ||= {enabled:false,protocol:'h2mux',max_connections:1,min_streams:4,padding:false};$('outbound-settings').value=JSON.stringify(o,null,2);notice('Mux settings added, initially disabled. Enable only with a compatible server.');}catch(e){notice(e.message);}
});
$('add-sni').addEventListener('click',()=>{try{readSNI();$('sni-enabled').checked=true;applySNI();}catch(e){notice(e.message);}});
$('apply-settings').addEventListener('click',()=>{
 try{
  if(settingsSnapshot!==$('config').value)throw Error('The native editor changed. Read editor settings again before applying.');
  const c=JSON.parse($('config').value),patch=JSON.parse($('outbound-settings').value),global=JSON.parse($('global-settings').value);
  if(!global||Array.isArray(global)||Object.keys(global).some(k=>!['dns','route'].includes(k)))throw Error('Global settings accept dns and route only. Use the native editor for other fields.');
  const current=c.outbounds[Number($('outbound-select').value)];if(patch.type!==current.type||patch.tag!==current.tag)throw Error('Change outbound types or tags in the native editor.');
  if('server' in current){patch.server=$('setting-server').value.trim();patch.server_port=Number($('setting-port').value);if(!patch.server||!Number.isInteger(patch.server_port)||patch.server_port<1||patch.server_port>65535)throw Error('Enter a server and port from 1 to 65535.');}
  $('config').value=JSON.stringify(VloadProfiles.update(c,Number($('outbound-select').value),patch,global),null,2);readSettings();notice('Settings applied to the editor. Save and check to use them.');
 }catch(e){notice(e instanceof SyntaxError?'Invalid settings JSON.':e.message);}
});
$('logout').addEventListener('click',()=>{$('share-link').value='';$('outbound-settings').value='';$('global-settings').value='';$('setting-server').value='';$('setting-port').value='';$('outbound-select').replaceChildren();settingsSnapshot='';});
async function refreshLibrary(){const r=await api('library');$('saved-library').replaceChildren(...r.profiles.map(p=>{const o=document.createElement('option');o.value=p.id;o.textContent=p.name;return o;}));if(typeof refreshNativeProfiles==='function')await refreshNativeProfiles();}
$('library-refresh').addEventListener('click',async()=>{try{await refreshLibrary();notice('Profile library refreshed.');}catch(e){notice(e.message);}});
$('library-save').addEventListener('click',async()=>{try{const config=JSON.parse($('config').value);const r=await api('library',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:$('name').value,config,editor_settings:editorSettings})});await refreshLibrary();$('saved-library').value=r.id;notice(r.message);}catch(e){notice(e.message);}});
$('library-load').addEventListener('click',async()=>{try{const id=$('saved-library').value;if(!id)throw Error('Refresh and select a library profile first.');if($('config').value.trim()&&!confirm('Replace the editor contents?'))return;const p=await api('library/'+id);if(p.locked_import)throw Error('Locked profiles cannot be edited. Use Select saved profile.');editorSettings=p.editor_settings||{};$('name').value=p.name;$('config').value=JSON.stringify(p.config,null,2);readSettings(true);notice('Loaded into editor. Save draft when ready to use this profile.');}catch(e){notice(e.message);}});
$('library-delete').addEventListener('click',async()=>{try{const id=$('saved-library').value;if(!id)return;if(!confirm('Delete this library copy? The saved active draft is unchanged.'))return;const r=await api('library/'+id,{method:'DELETE'});await refreshLibrary();notice(r.message);}catch(e){notice(e.message);}});
$('logout').addEventListener('click',()=>{$('saved-library').replaceChildren();});

for(const mode of ['netgear','direct'])$('mode-'+mode).addEventListener('click',async()=>{
 if(connectionBusy||!activationReady)return;
 if(mode==='direct'&&!confirm('Stop Netgear VPN for all directly connected devices and let MikroTik handle its own clients?'))return;
 connectionBusy=true;
 try{const res=await api('upstream',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode})});notice(res.message)}
 catch(e){notice(e.message)}
 finally{connectionBusy=false;try{showStatus(await api('status'))}catch{}}
});
