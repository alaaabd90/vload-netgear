'use strict';
Object.assign(protocolNames,{'vless':'VLESS','http':'HTTP','trojan-go':'Trojan Go','wireguard':'WireGuard','openvpn-client':'OpenVPN','openconnect':'OpenConnect','mieru':'Mieru','trojan-go':'Trojan-Go','naive':'Naive'});
const routerSettingsSchema={type:'object',properties:{fake_dns:{type:'boolean'},traffic_sniffing:{type:'string',enum:['static-quic','off','routing','destination']},prefer_bbr:{type:'boolean'}}};
let profileLayouts=null,formSchema=null,androidProfileDefaults=null,defaultSettings={log:{level:'debug'}},editingLibraryID='',nativeConnection='';
const nativeReady=Promise.all(['/core-schema.json','/android-profile-defaults.json','/plugin-schema.json','/android-profile-layouts.json'].map(url=>fetch(url).then(r=>{if(!r.ok)throw Error('Profile editor could not load. Reload the page.');return r.json();}))).then(([schema,defaults,plugins,layouts])=>{profileLayouts=layouts;formSchema=schema;formSchema.$defs.Outbound.oneOf.push(...plugins);const resolve=VloadForms.resolver(schema);formSchema.$defs.Outbound.oneOf=VloadForms.variants(formSchema.$defs.Outbound,resolve).filter(v=>['mieru','trojan-go','naive','anytls','direct','http','hysteria','hysteria2','selector','shadowsocks','shadowtls','snell','socks','ssh','trojan','tuic','urltest','vless','vmess'].includes(v.properties?.type?.const));for(const v of formSchema.$defs.Outbound.oneOf){if(v.properties?.type?.const==='naive')v.properties.tls={type:'object',properties:{enabled:{const:true},server_name:{type:'string'},certificate:{type:'array',items:{type:'string'}},ech:formSchema.$defs.OutboundTLSOptions?.properties?.ech||{type:'object',properties:{enabled:{type:'boolean'},config:{type:'array',items:{type:'string'}}}}}};}formSchema.$defs.Endpoint.oneOf=formSchema.$defs.Endpoint.oneOf.filter(v=>['wireguard','openvpn-client','openconnect'].includes(v.properties?.type?.const));androidProfileDefaults=defaults;return schema;}).catch(e=>{notice(e.message);throw e;});
function clearNativeEditor(){for(const id of ['profile-router-settings','profile-fields','routing-fields','dns-fields','endpoint-fields'])$(id).replaceChildren();$('profile-editor').hidden=true;}
function nativeError(message){notice(message);}
function profileSafety(config){
 for(const o of config.outbounds||[]){if(o.tls?.snispoof){if(!o.tls.enabled||o.tls.insecure||o.tls.reality?.enabled)throw Error('SNISpoof requires verified ordinary TLS. Disable SNISpoof before using Reality or disabling TLS.');}}
}
function updateNativeConfig(config){profileSafety(config);$('config').value=JSON.stringify(config,null,2);readSettings(false,true);notice('Unsaved changes. Save profile to keep them.');}
function formOptions(title){return {title,error:nativeError,fixedType:title==='Server Settings',advanced:(path,key)=>path.length===0&&['tag','detour','bind_interface','inet4_bind_address','inet6_bind_address','bind_address_no_port','routing_mark','reuse_addr','connect_timeout','tcp_multi_path','disable_tcp_keep_alive','tcp_keep_alive','tcp_keep_alive_interval','udp_fragment','domain_resolver','network_strategy','network_type','fallback_network_type','fallback_delay','network'].includes(key),skip:(path,key)=>key==='snispoof'||key==='override_android_vpn'||key==='engine'||key==='protect_path'||key==='netns'};}
function renderProfileFields(reset=false){
 if(!formSchema||!$('config').value.trim())return;
 const c=JSON.parse($('config').value);if(reset||!nativeConnection)nativeConnection=c.endpoints?.length?'endpoints:0':'outbounds:0';let [kind,idx]=nativeConnection.split(':');let index=Number(idx);if(!c[kind]?.[index]){kind='outbounds';index=0;nativeConnection='outbounds:0';}const o=c[kind]?.[index];if(!o)return;
 $('profile-editor').hidden=false;$('add-profile-menu').open=false;$('profile-editor-title').textContent='Profile config ? '+(protocolNames[o.type]||o.type);$('native-sni').hidden=kind==='endpoints'||!['vless','vmess','trojan','http','anytls','shadowtls'].includes(o.type);
 VloadProfileUI.editor($('profile-fields'),formSchema,{oneOf:(kind==='endpoints'?formSchema.$defs.Endpoint:formSchema.$defs.Outbound).oneOf.filter(v=>v.properties?.type?.const===o.type)},o,outbound=>{const next=JSON.parse($('config').value);next[kind][index]=outbound;updateNativeConfig(next);},{layouts:profileLayouts,error:nativeError,read:()=>JSON.parse($('config').value)[kind][index]});
 $('profile-router-settings').replaceChildren();
 const routeSchema=formSchema.properties.route;
 renderAndroidRoutes($('routing-fields'),formSchema,()=>JSON.parse($('config').value).route||{},route=>{const next=JSON.parse($('config').value);next.route=route;updateNativeConfig(next);});
 const dnsSchema=formSchema.properties.dns;
 VloadForms.editor($('dns-fields'),formSchema,dnsSchema,c.dns||{},dns=>{const next=JSON.parse($('config').value);next.dns=dns;updateNativeConfig(next);},formOptions('DNS'));
 $('profile-endpoints').hidden=true;$('profile-connection-selector').hidden=(c.outbounds?.length||0)+(c.endpoints?.length||0)<=1;
 $('native-outbound').replaceChildren(...['outbounds','endpoints'].flatMap(group=>(c[group]||[]).map((v,i)=>{const opt=document.createElement('option');opt.value=group+':'+i;opt.textContent=(v.tag||v.type)+' ('+v.type+')';return opt;})));$('native-outbound').value=nativeConnection;

}
async function initializeNativeUI(){
 const epoch=sessionEpoch;await nativeReady;assertSession(epoch);defaultSettings=await api('preferences');
 $('connection-mode').value=defaultSettings.connection?.mode||'lan';
 renderRoutingPreferences();
 renderAdvancedDefaults();
 if($('config').value.trim())renderProfileFields();$('profile-editor').hidden=true;await refreshNativeProfiles();
}
function renderAdvancedDefaults(){
 const properties={};for(const k of ['log','dns','ntp','certificate','route'])properties[k]=formSchema.properties[k];
 VloadForms.editor($('default-settings-fields'),formSchema,{type:'object',properties},defaultSettings,(next,path)=>{defaultSettings=path.length?VloadForms.setAt(defaultSettings,path,path.reduce((v,k)=>v?.[k],next)):{...next,vload:defaultSettings.vload,connection:defaultSettings.connection};renderRoutingPreferences();$('settings-state').textContent='Unsaved changes. Tap Save settings.';},{...formOptions('Defaults for new profiles'),openDepth:0});
}
$('advanced-defaults').addEventListener('toggle',()=>{if($('advanced-defaults').open)renderAdvancedDefaults();});
async function refreshNativeProfiles(){
 const [list,groups]=await Promise.all([api('library'),api('groups')]);profileRows=list.profiles;profileGroups=groups;$('profile-cards').replaceChildren();
 if(!list.profiles.length){const empty=document.createElement('p');empty.className='empty-profiles';empty.textContent='No profiles. Tap + to add a profile or import from clipboard.';$('profile-cards').append(empty);}
 for(const p of list.profiles){
  const card=document.createElement('article');card.dataset.profileId=p.id;card.dataset.profileName=p.name;card.className='profile-card'+(p.selected==='true'?' selected':'');const title=document.createElement('h3');title.textContent=p.name;card.append(title);if(p.locked_import==='true'){const lock=document.createElement('small');lock.textContent='Locked profile ? details hidden; export disabled';card.append(lock);}if(p.selected==='true'){const badge=document.createElement('small');badge.textContent='Selected for Start';badge.className='profile-selected';card.append(badge);}const actions=document.createElement('div');actions.className='actions';card.append(actions);
  const add=(label,fn)=>{const b=document.createElement('button');b.type='button';b.className='secondary';b.textContent=label;b.dataset.action=label.toLowerCase();b.setAttribute('aria-label',label);b.addEventListener('click',async()=>{try{await fn();}catch(e){notice(e.message);}});actions.append(b);return b;};
  add('Select',async()=>{await api('library/'+p.id,{method:'POST'});const saved=await api('profile');editingLibraryID=p.id;loadSavedEditor(saved);if(saved.profile?.locked_import){$('profile-editor').hidden=true;$('profile-fields').replaceChildren();}$('profile-editor').hidden=true;await refreshNativeProfiles();notice('Profile selected. Tap Start to connect.');});
  if(p.locked_import!=='true')add('Edit',async()=>{const profile=await api('library/'+p.id);if(profile.locked_import)throw Error('This profile is locked by its owner. You can select it, but its connection details cannot be edited.');if($('config').value.trim()&&!confirm('Open this profile? Unsaved editor changes will be replaced.'))return;editingLibraryID=p.id;editorSettings=profile.editor_settings||{};$('name').value=profile.name;$('config').value=JSON.stringify(profile.config,null,2);readSettings(true);showPage('configuration');$('profile-editor').scrollIntoView({block:'start'});});
  add('Delete',async()=>{if(!confirm('Delete '+p.name+' from saved profiles?'))return;await api('library/'+p.id,{method:'DELETE'});if(editingLibraryID===p.id)editingLibraryID='';await refreshNativeProfiles();});
  add('Move to group',()=>moveProfileToGroup(p.id));
  const menu=document.createElement('details');menu.className='profile-overflow';const more=document.createElement('summary');more.textContent='\u22ee';more.setAttribute('aria-label','Profile actions');menu.append(more);for(const b of [...actions.children])if(['delete','move to group'].includes(b.dataset.action))menu.append(b);actions.append(menu);
  title.tabIndex=0;title.setAttribute('role','button');title.setAttribute('aria-label','Select '+p.name);title.onclick=()=>actions.querySelector('[data-action=select]').click();title.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();title.click();}};
  $('profile-cards').append(card);
 }
 renderGroups();
}
$('native-outbound').addEventListener('change',()=>{nativeConnection=$('native-outbound').value;if(nativeConnection.startsWith('outbounds:'))$('outbound-select').value=nativeConnection.split(':')[1];readSettings();});
$('new-profile').addEventListener('click',async()=>{const epoch=sessionEpoch;try{await nativeReady;assertSession(epoch);if($('config').value.trim()&&!confirm('Create a profile? Unsaved editor changes will be replaced.'))return;const key=$('new-protocol').value,c=JSON.parse(JSON.stringify(androidProfileDefaults[key]));for(const[k,v]of Object.entries(defaultSettings))if(k!=='connection')c[k]=JSON.parse(JSON.stringify(v));c.route ||= {};c.route.final ||= c.outbounds[0].tag;editingLibraryID='';editorSettings={};$('name').value=protocolNames[key]||key;$('config').value=JSON.stringify(c,null,2);readSettings(true);$('add-profile-menu').open=false;notice('New profile with router defaults. Enter your server and credentials, then save.');}catch(e){notice(e.message);}});
$('native-save').addEventListener('click',async()=>{try{
 const name=$('name').value.trim();if(!name)throw Error('Enter a profile name.');const config=JSON.parse($('config').value);profileSafety(config);
 const body=JSON.stringify({name,config,editor_settings:editorSettings});
 const saved=await api('library'+(editingLibraryID?'/'+editingLibraryID:''),{method:editingLibraryID?'PUT':'POST',headers:{'Content-Type':'application/json'},body});editingLibraryID=saved.id;
 await assignNewProfileGroup(saved.id);await refreshNativeProfiles();$('profile-editor').hidden=true;notice('Profile saved. Select it from the list to use it.');
}catch(e){notice(e.message);}});
function renderRoutingPreferences(){renderAndroidSettings();}
$('editor-close').addEventListener('click',()=>{$('profile-editor').hidden=true;$('native-refresh').focus();});
$('defaults-save').addEventListener('click',async()=>{try{const r=await api('preferences',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(defaultSettings)});notice('');$('settings-state').textContent='Settings saved. Your running connection is unchanged.';}catch(e){$('settings-state').textContent=e.message;}});
$('native-refresh').addEventListener('click',()=>refreshNativeProfiles().catch(e=>notice(e.message)));
$('logout').addEventListener('click',()=>{preserveAndroidSettings();editingLibraryID='';nativeConnection='';defaultSettings={log:{level:'debug'}};for(const id of ['profile-router-settings','profile-fields','routing-fields','dns-fields','endpoint-fields','default-settings-fields','routing-preferences','profile-cards'])$(id).replaceChildren();$('profile-editor').hidden=true;for(const dialog of document.querySelectorAll('dialog')){dialog.close();dialog.remove();}});
nativeReady.then(()=>{for(const key of Object.keys(androidProfileDefaults)){const o=document.createElement('option');o.value=key;o.textContent=protocolNames[key]||key;$('new-protocol').append(o);}}).catch(()=>{});

$('defaults-apply-profile').addEventListener('click',()=>{try{if(!$('config').value.trim())throw Error('Open an unlocked profile in Configuration first.');const next=JSON.parse($('config').value);for(const[k,v]of Object.entries(defaultSettings))if(k!=='vload'&&k!=='connection')next[k]=JSON.parse(JSON.stringify(v));updateNativeConfig(next);showPage('configuration');notice('Settings applied to the open editor. Save and select this profile to use them.');}catch(e){notice(e.message);}});

$('connection-mode').addEventListener('change',()=>{defaultSettings.connection={...defaultSettings.connection,mode:$('connection-mode').value};$('settings-state').textContent='Unsaved changes. Tap Save settings. Sharing mode changes on the next Start.';});
