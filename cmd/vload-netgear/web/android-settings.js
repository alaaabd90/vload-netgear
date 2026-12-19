'use strict';
// Labels and category order verified against the signed 1.4.53 UI.
function preserveAndroidSettings(){
 for(const id of ['auto-connect-setting','kernel-capabilities','connection-mode-setting','advanced-defaults'])if($(id))$('settings-storage').append($(id));
}
function renderAndroidSettings(){
 preserveAndroidSettings();
 const host=$('routing-preferences');host.replaceChildren();
 defaultSettings.vload={fake_dns:true,traffic_sniffing:'static-quic',prefer_bbr:true,...defaultSettings.vload};
 const el=(tag,cls,text)=>{const n=document.createElement(tag);n.className=cls||'';if(text!==undefined)n.textContent=text;return n;};
 const dirty=()=>{$('settings-state').textContent='Unsaved changes. Tap Save settings.';};
 function category(title,id){const section=el('section','android-category');section.id=id;section.append(el('h2','android-category-title',title));host.append(section);return section;}
 function row(parent,key,title,summary){const n=el('div','preference-row android-preference');n.dataset.path=key;const text=el('div');text.append(el('span','preference-title',title),el('span','preference-summary',summary));const icon=el('span','preference-icon');icon.setAttribute('aria-hidden','true');const svg=document.createElementNS('http://www.w3.org/2000/svg','svg'),use=document.createElementNS('http://www.w3.org/2000/svg','use');svg.setAttribute('viewBox','0 0 24 24');use.setAttribute('href','/android-icons.svg#'+key);svg.append(use);icon.append(svg);n.append(icon,text);parent.append(n);return n;}
 function toggle(parent,key,title,summary){const r=row(parent,key,title,summary);const input=el('input');input.type='checkbox';input.checked=defaultSettings.vload[key];input.setAttribute('role','switch');input.setAttribute('aria-label',title);input.addEventListener('change',()=>{defaultSettings.vload[key]=input.checked;dirty();});r.append(input);r.addEventListener('click',e=>{if(e.target!==input)input.click();});}
 function edit(parent,key,title,get,save,choices,hint=''){
  const r=row(parent,key,title,hint||get());r.tabIndex=0;r.setAttribute('role','button');r.setAttribute('aria-label',title);
  function open(){
   const dialog=el('dialog','preference-dialog'),form=el('form');dialog.append(form);form.append(el('h2','',title));
   const input=el(choices?'select':'input');input.setAttribute('aria-label',title);input.value=get();
   if(choices)for(const [value,label] of choices){const option=el('option','',label);option.value=value;input.append(option);}
   input.value=get();form.append(input);const error=el('p','hint');error.setAttribute('role','alert');form.append(error);
   const actions=el('div','actions'),cancel=el('button','secondary','Cancel'),ok=el('button','','OK');cancel.type='button';ok.type='submit';actions.append(cancel,ok);form.append(actions);
   const close=()=>{dialog.close();dialog.remove();r.focus();};cancel.onclick=close;
   dialog.addEventListener('cancel',e=>{e.preventDefault();close();});
   form.onsubmit=e=>{e.preventDefault();try{save(input.value);dirty();r.querySelector('.preference-summary').textContent=choices?choices.find(x=>x[0]===get())?.[1]||get():get();if($('advanced-defaults').open)renderAdvancedDefaults();close();}catch(e){error.textContent=e.message;}};
   host.append(dialog);dialog.showModal();input.focus();
  }
  if(choices)r.querySelector('.preference-summary').textContent=choices.find(x=>x[0]===get())?.[1]||get();
  r.onclick=open;r.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();open();}};
 }
 const app=category('App Settings','android-app-settings');
 app.append($('auto-connect-setting'));
 toggle(app,'prefer_bbr','BBR','Use BBR congestion control for VPN connections. Off keeps the system default.');
 app.append($('kernel-capabilities'));
 edit(app,'log.level','Log Level',()=>defaultSettings.log?.level||'debug',v=>{defaultSettings.log={...defaultSettings.log,level:v};},['trace','debug','info','warn','error','fatal','panic'].map(x=>[x,x]));
 app.append(el('p','android-setting-note','Log Level and DNS values below are defaults for new profiles. Existing profiles keep their saved values; use Copy defaults to open editor to update one.'));
 const routing=category('Route Settings','android-route-settings');
 row(routing,'bypass_lan','Bypass LAN','Enabled for router sharing. Local network destinations stay direct.');
 edit(routing,'traffic_sniffing','Enable Traffic Sniffing',()=>defaultSettings.vload.traffic_sniffing,v=>{defaultSettings.vload.traffic_sniffing=v;},[['off','Disable'],['routing','Sniff result for routing'],['destination','Sniff result for destination'],['static-quic','Static QUIC Port Match']]);
 row(routing,'ipv6','IPv6 Route','Disable — forwarded IPv6 is blocked while LAN sharing is active.');
 const dns=category('DNS Settings','android-dns-settings');
 for(const [tag,title] of [['dns-remote','Remote DNS'],['dns-direct','Direct DNS']])edit(dns,tag,title,()=>dnsAddress((defaultSettings.dns?.servers||[]).find(s=>s.tag===tag)),value=>{
  const old=(defaultSettings.dns?.servers||[]).find(s=>s.tag===tag)||{tag,...(tag==='dns-remote'?{detour:'proxy'}:{})};
  const replacement=parseDNSAddress(value,old);
  const servers=[...(defaultSettings.dns?.servers||[])];const i=servers.findIndex(s=>s.tag===tag);if(i<0)servers.push(replacement);else servers[i]=replacement;
  defaultSettings.dns={...defaultSettings.dns,servers};
 });
 toggle(dns,'fake_dns','Enable FakeDNS','May cause other applications to need restarting to reconnect after the proxy stops.');
 dns.append(el('p','android-setting-note','FakeDNS is global and applies on the next Start. LAN DNS is captured only while Wi-Fi/Ethernet sharing is active.'));
 const inbound=category('Inbound Settings','android-inbound-settings');
 inbound.append($('connection-mode-setting'));
 const larger=row(inbound,'large_tcp','Larger TCP buffers','During LAN sharing, raise stock 1 MiB TCP limits to 4 MiB router-wide if memory allows. Stop restores the previous limits. Check Tools after Start.');
 larger.querySelector('use').setAttribute('href','/android-icons.svg#prefer_bbr');
 const box=el('input');box.type='checkbox';box.setAttribute('role','switch');box.setAttribute('aria-label','Larger TCP buffers');
 box.checked=defaultSettings.connection?.large_tcp===true;
 box.onchange=()=>{defaultSettings.connection={mode:'lan',...defaultSettings.connection,large_tcp:box.checked};dirty();};
 larger.append(box);larger.onclick=e=>{if(e.target!==box)box.click();};
 const advanced=category('Advanced Settings','android-advanced-settings');advanced.append($('advanced-defaults'));

}
function dnsAddress(s){
 if(!s)return '';if(s.type==='local')return 'local';
 if(!['https','h3','tls','quic','tcp','udp'].includes(s.type))return 'Custom resolver — edit in Advanced Settings';
 const host=s.server?.includes(':')?'['+s.server+']':s.server;
 const standard={https:443,h3:443,tls:853,quic:853,tcp:53,udp:53}[s.type];
 return s.type+'://'+host+(s.server_port&&s.server_port!==standard?':'+s.server_port:'')+(['https','h3'].includes(s.type)?s.path||'/dns-query':'');
}
function parseDNSAddress(value,old){
 value=value.trim();if(value==='local')return {type:'local',tag:old.tag};
 let u;try{u=new URL(value);}catch{throw Error('Enter a DNS URL, such as https://freedns.controld.com/p2.');}
 const type=u.protocol.slice(0,-1);if(!['https','h3','tls','quic','tcp','udp'].includes(type)||!u.hostname||u.username||u.password||u.hash||u.search)throw Error('Use an HTTPS, H3, TLS, QUIC, TCP or UDP DNS URL without credentials or a query.');
 if(!['https','h3'].includes(type)&&u.pathname&&u.pathname!=='/')throw Error('Only HTTPS and H3 DNS URLs accept a path.');
 const next={...old,type,server:u.hostname.replace(/^\[|\]$/g,''),server_port:Number(u.port||({https:443,h3:443,tls:853,quic:853,tcp:53,udp:53}[type]))};
 if(!Number.isInteger(next.server_port)||next.server_port<1||next.server_port>65535)throw Error('DNS port must be between 1 and 65535.');
 if(['https','h3'].includes(type))next.path=u.pathname||'/dns-query';else delete next.path;
 if(!/^\d+\.\d+\.\d+\.\d+$/.test(next.server)&&!next.server.includes(':'))next.domain_resolver ||= 'bootstrap-local';
 return next;
}
