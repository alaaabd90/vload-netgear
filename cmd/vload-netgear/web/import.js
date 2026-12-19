'use strict';
(function(root){
 const profiles=typeof module!=='undefined'?require('./profiles.js'):root.VloadProfiles;
 const sni=typeof module!=='undefined'?require('./sni.js'):root.VloadSNI;
 const extras=['snispoofEnabled','snispoofSettings','enableECH','echConfig','enableMux','muxPadding','muxType','muxConcurrency','tcpFastOpen','sniFragment','allowInsecure','cert','ed','eh','packetEncoding'];
 const decode64=s=>new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)));
 const encode64=s=>btoa(Array.from(new TextEncoder().encode(s),c=>String.fromCharCode(c)).join(''));
 function truth(v){return v===true||v===1||v==='1'||v==='true';}
 function link(input){
  if(input.startsWith('sn://'))throw Error('universal binary profiles need the matching bean decoder; this build cannot import them yet. Export a standard link or native JSON.');
  let base=input,values={};
  if(input.startsWith('vmess://')){const v=JSON.parse(decode64(input.slice(8)));for(const k of [...extras,'pbk','sid'])if(k in v){values[k]=v[k];delete v[k];}if(v.tls==='reality'){if(!values.pbk)throw Error('Reality needs a public key.');v.tls='tls';}base='vmess://'+encode64(JSON.stringify(v));}
  else{const u=new URL(input);for(const k of extras){if(u.searchParams.getAll(k).length>1)throw Error('Duplicate import option: '+k);if(u.searchParams.has(k)){values[k]=u.searchParams.get(k);u.searchParams.delete(k);}}base=u.toString();}
  const p=profiles.parseLink(base);let o=p.config.outbounds[0];
  if(['vmess','vless'].includes(o.type)){const packet=values.packetEncoding||'xudp';if(!['xudp','packet','packetaddr'].includes(packet))throw Error('Unsupported packet encoding.');o.packet_encoding=packet==='packet'?'packetaddr':packet;}
  if(values.pbk){if(!o.tls?.enabled)throw Error('Reality requires TLS.');o.tls.reality={enabled:true,public_key:values.pbk,short_id:values.sid||''};o.tls.utls ||= {enabled:true,fingerprint:'chrome'};}
  if('tcpFastOpen' in values)o.tcp_fast_open=truth(values.tcpFastOpen);
  if(truth(values.enableMux)){
   const type=Number(values.muxType||0),concurrency=Number(values.muxConcurrency||1);
   if(![0,1,2].includes(type)||!Number.isInteger(concurrency)||concurrency<1)throw Error('Invalid mux settings.');
   o.multiplex={enabled:true,padding:truth(values.muxPadding),protocol:['h2mux','smux','yamux'][type],max_connections:concurrency,min_streams:4};
  }
  // Keep disabled preferences for a subsequent edit/export.
  p.editor_settings={android_link:values};
  if(o.tls){
   if('allowInsecure' in values)o.tls.insecure=truth(values.allowInsecure);
   if(values.cert)o.tls.certificate=String(values.cert).split(/\r?\n/);
   if(truth(values.sniFragment))o.tls.fragment=true;
   if(truth(values.enableECH)){o.tls.ech={enabled:true};if(values.echConfig)o.tls.ech.config=String(values.echConfig).startsWith('-----BEGIN')?String(values.echConfig).split(/\r?\n/):['-----BEGIN ECH CONFIGS-----',String(values.echConfig).replace(/\s/g,''),'-----END ECH CONFIGS-----'];}
  }else if(truth(values.allowInsecure)||values.cert||truth(values.enableECH)||truth(values.sniFragment))throw Error('TLS options on a non-TLS profile cannot be applied.');
  if(o.transport?.type==='ws'){
   const parts=o.transport.path.split('?ed=');if(parts.length>1){o.transport.path=parts[0];o.transport.max_early_data=Number(parts[1])||2048;o.transport.early_data_header_name='Sec-WebSocket-Protocol';}
   if(values.ed){const n=Number(values.ed);if(!Number.isInteger(n)||n<0)throw Error('Invalid WebSocket early data.');o.transport.max_early_data=n;}
   if(values.eh)o.transport.early_data_header_name=values.eh;
  }else if(values.ed||values.eh)throw Error('Early-data options require WebSocket.');
  if('snispoofEnabled' in values||values.snispoofSettings){const raw=values.snispoofSettings?JSON.parse(values.snispoofSettings):{};const result=sni.toggle(p.config,0,truth(values.snispoofEnabled),raw,p.editor_settings);p.config=result.config;p.editor_settings=result.editor_settings;}
  return p;
 }
 function native(v){
  if(Array.isArray(v))return v.flatMap(native);
  if(!v||typeof v!=='object')throw Error('Expected a profile or configuration object.');
  if(v.config?.outbounds)return [{name:String(v.name||'Imported profile').slice(0,120),config:v.config,...(v.editor_settings?{editor_settings:v.editor_settings}:{})}];
  if(Array.isArray(v.outbounds))return [{name:'Imported configuration',config:v}];
  if(v.type&&v.server){const tag=v.tag||'proxy';return [{name:v.tag||v.type,config:{inbounds:[{type:'mixed',listen:'127.0.0.1',listen_port:2080}],outbounds:[{...v,tag}],route:{final:tag}}}];}
  throw Error('This JSON format needs a format-specific converter; it has not been imported.');
 }
 function parse(text,depth=0){
  const input=text.trim();if(!input)throw Error('The clipboard or input is empty.');if(input.length>8*1024*1024)throw Error('Import exceeds 8 MiB.');
  let result;
  if(input.startsWith('{')||input.startsWith('['))result=native(JSON.parse(input));
  else if(/^[A-Za-z0-9+/_=\s-]+$/.test(input)&&!input.includes('://')){if(depth)throw Error('Invalid base64 profile list.');result=parse(decode64(input.replace(/\s/g,'')),depth+1);}
  else{if(input.includes('proxies:')||input.includes('[Interface]'))throw Error('Clash YAML and WireGuard INI conversion are not implemented yet; use native sing-box JSON.');const links=input.split(/\s+/).filter(Boolean);if(links.length>100)throw Error('Import at most 100 profiles at a time.');result=links.map(link);}
  if(result.length>100)throw Error('Import at most 100 profiles at a time.');return result;
 }
 const api={parse,link};if(typeof module!=='undefined')module.exports=api;else root.VloadImport=api;
})(globalThis);
