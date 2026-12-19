'use strict';
(function(root) {
 const clone = x => JSON.parse(JSON.stringify(x));
 const object = x => x && typeof x === 'object' && !Array.isArray(x);
 function merge(base, patch) {
  if (!object(patch)) throw new Error('Settings must be a JSON object.');
  const out = object(base) ? clone(base) : {};
  for (const [k,v] of Object.entries(patch)) {
   if (['__proto__','prototype','constructor'].includes(k)) throw new Error('Invalid settings key.');
   if (v === null) delete out[k]; else out[k] = object(v) ? merge(out[k],v) : clone(v);
  }
  return out;
 }
 function update(config, index, outboundPatch, globalPatch) {
  const result=clone(config);
  if (!Array.isArray(result.outbounds) || !result.outbounds[index]) throw new Error('Select an outbound first.');
  result.outbounds[index]=merge(result.outbounds[index],outboundPatch);
  const o=result.outbounds[index];
  if (o.tls?.snispoof?.fake_enabled && (!o.tls.enabled || o.tls.insecure || o.tls.reality?.enabled)) throw new Error('Fake SNI requires verified ordinary TLS; it cannot be combined with Reality.');
  return merge(result,globalPatch);
 }
 function decode64(s) {
  s=s.replace(/-/g,'+').replace(/_/g,'/');s+='='.repeat((4-s.length%4)%4);
  return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(s),c=>c.charCodeAt(0)));
 }
 function profile(o,name) {
  return {name:(name||o.type).slice(0,120),config:{log:{level:'warn'},inbounds:[{type:'mixed',tag:'local-proxy',listen:'127.0.0.1',listen_port:2080}],outbounds:[{...o,tag:'proxy'}],route:{final:'proxy'}}};
 }
 function transport(o,type,path,host,service) {
  if (!type || type==='tcp') return;
  if (type==='ws') o.transport={type:'ws',path:path||'/',...(host?{headers:{Host:host}}:{})};
  else if(type==='grpc') o.transport={type:'grpc',service_name:service||''};
  else if(type==='httpupgrade') o.transport={type,path:path||'/',host:host||''};
  else throw new Error('This link transport needs native JSON import: '+type);
 }
 function parseLink(text) {
  const input=text.trim();if(input.length>65536)throw new Error('Share link is too large.');
  if(input.startsWith('trojan-go://')||input.startsWith('naive+')){
   const u=new URL(input),kind=u.protocol.slice(0,-1),q=u.searchParams;
   const naive=kind.startsWith('naive+');
   if(naive&&!['naive+https','naive+quic'].includes(kind))throw Error('Naive requires HTTPS or QUIC.');
   const allowed=naive?['sni','extra-headers','insecure-concurrency','sUoT','uot']:['sni','type','host','path','encryption','plugin'];
   for(const key of q.keys()){if(q.getAll(key).length!==1)throw Error('Duplicate link option: '+key);if(!allowed.includes(key))throw Error('Unmapped link option: '+key);}
   const port=Number(u.port||443);if(!u.hostname||!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid server or port.');
   const o={type:naive?'naive':'trojan-go',server:u.hostname.replace(/^\[|\]$/g,''),server_port:port,password:decodeURIComponent(naive?u.password:u.username),tls:{...(naive?{enabled:true}:{}),server_name:q.get('sni')||q.get('peer')||u.hostname}};
   if(naive){
    o.username=decodeURIComponent(u.username);o.quic=kind==='naive+quic';
    if(q.has('insecure-concurrency')){const n=Number(q.get('insecure-concurrency'));if(!Number.isInteger(n)||n<0)throw Error('Invalid Naive concurrency.');o.insecure_concurrency=n;}
    if(q.has('extra-headers')){o.extra_headers={};for(const line of q.get('extra-headers').split(/\r?\n/)){const at=line.indexOf(':');if(at<=0)throw Error('Invalid extra header.');const key=line.slice(0,at).trim();if(['__proto__','constructor','prototype'].includes(key))throw Error('Invalid header name.');(o.extra_headers[key]||=[]).push(line.slice(at+1).trim());}}
    o.udp_over_tcp={enabled:q.get('sUoT')==='1'||['1','true'].includes(q.get('uot'))};
   }else{
    if(q.get('plugin'))throw Error('Trojan-Go transport plugins are not supported; no options were discarded.');
    const type=q.get('type')||'original';if(!['original','ws'].includes(type))throw Error('Unsupported Trojan-Go transport.');
    o.transport={type,...(type==='ws'?{host:q.get('host')||'',path:q.get('path')||'/'}:{})};
    if(type==='original'&&(q.has('host')||q.has('path')))throw Error('WebSocket fields require WebSocket transport.');
    const encryption=q.get('encryption')||'none';if(encryption!=='none'){const match=/^ss;([^:]+):([\s\S]+)$/.exec(encryption);if(!match)throw Error('Invalid Trojan-Go Shadowsocks encryption.');o.shadowsocks={enabled:true,method:match[1].toUpperCase(),password:match[2]};}
   }
   return profile(o,decodeURIComponent(u.hash.slice(1)));
  }
  if(input.startsWith('vmess://')) {
   const v=JSON.parse(decode64(input.slice(8)));
   for(const k of Object.keys(v))if(!['v','ps','add','port','id','aid','scy','net','type','host','path','tls','sni','alpn','fp'].includes(k))throw new Error('Unmapped VMess option: '+k+'. Use native JSON.');
   const port=Number(v.port);
   if(!v.add||!v.id||!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid VMess server, UUID or port.');
   if(v.type&&v.type!=='none')throw new Error('VMess header obfuscation requires native JSON import.');
   const o={type:'vmess',server:v.add,server_port:port,uuid:v.id,security:v.scy||'auto',alter_id:Number(v.aid||0)};
   if(v.tls==='tls')o.tls={enabled:true,server_name:v.sni||v.host||v.add};else if(v.tls&&v.tls!=='none')throw new Error('Unsupported VMess TLS mode.');
   if(o.tls&&v.alpn)o.tls.alpn=v.alpn.split(',');
   if(o.tls&&v.fp)o.tls.utls={enabled:true,fingerprint:v.fp};
   transport(o,v.net,v.path,v.host,v.path);return profile(o,v.ps);
  }
  const u=new URL(input),kind=u.protocol.slice(0,-1),q=u.searchParams;
  if(!['vless','trojan','ss','hysteria2','hy2','tuic','socks','socks5','http','https'].includes(kind))throw new Error('This protocol needs native JSON import.');
  const tlsFields=['security','sni','fp','alpn'];
  const transports=['type','path','host','serviceName'];
  const allowed=kind==='vless'?[...tlsFields,...transports,'pbk','sid','flow','encryption','packetEncoding']:kind==='trojan'?[...tlsFields,...transports]:['hy2','hysteria2'].includes(kind)?['sni','alpn','obfs','obfs-password']:kind==='tuic'?['sni','alpn','congestion_control','udp_relay_mode']:kind==='https'?['sni','alpn']:[];
  for(const key of q.keys())if(q.getAll(key).length!==1)throw new Error('Duplicate link option: '+key);
  for(const key of q.keys())if(!allowed.includes(key))throw new Error('Unmapped link option: '+key+'. Use native JSON to preserve it.');
  if(q.has('encryption')&&q.get('encryption')!=='none')throw new Error('Unsupported VLESS encryption option.');
  const port=Number(u.port||(['socks','socks5'].includes(kind)?1080:kind==='http'?80:443));
  if(!u.hostname||!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid server or port.');
  const o={type:kind==='hy2'?'hysteria2':kind==='socks5'?'socks':kind==='https'?'http':kind,server:u.hostname.replace(/^\[|\]$/g,''),server_port:port};
  const user=decodeURIComponent(u.username),password=decodeURIComponent(u.password);
  if(kind==='ss') {
   const cred=password?user+':'+password:decode64(user);const split=cred.indexOf(':');if(split<1)throw new Error('Invalid Shadowsocks credentials.');
   o.type='shadowsocks';o.method=cred.slice(0,split);o.password=cred.slice(split+1);
  } else if(kind==='vless') {o.uuid=user;o.packet_encoding=q.get('packetEncoding')||'xudp';if(q.get('flow'))o.flow=q.get('flow');}
  else if(kind==='tuic'){o.uuid=user;o.password=password;o.congestion_control=q.get('congestion_control')||'cubic';if(q.get('udp_relay_mode'))o.udp_relay_mode=q.get('udp_relay_mode');}
  else if(['trojan','hy2','hysteria2'].includes(kind))o.password=user+(password?':'+password:'');
  else {o.username=user;o.password=password;if(o.type==='socks')o.version='5';}
  const security=q.get('security')||(['trojan','hy2','hysteria2','tuic','https'].includes(kind)?'tls':'none');
  if(!['none','tls','reality'].includes(security))throw new Error('Unsupported TLS security mode.');
  if(security!=='none') {
   o.tls={enabled:true,server_name:q.get('sni')||q.get('peer')||o.server};
   if(q.get('alpn'))o.tls.alpn=q.get('alpn').split(',');
   if(q.get('fp'))o.tls.utls={enabled:true,fingerprint:q.get('fp')};
   if(security==='reality') {if(kind!=='vless'||!q.get('pbk'))throw new Error('Reality needs VLESS and a public key.');o.tls.reality={enabled:true,public_key:q.get('pbk'),short_id:q.get('sid')||''};o.tls.utls ||= {enabled:true,fingerprint:'chrome'};}
  }
  transport(o,q.get('type'),q.get('path'),q.get('host'),q.get('serviceName'));
  if(q.get('obfs')) {if(o.type!=='hysteria2'||q.get('obfs')!=='salamander')throw new Error('Unsupported obfuscation.');o.obfs={type:'salamander',password:q.get('obfs-password')||''};}
  return profile(o,decodeURIComponent(u.hash.slice(1)));
 }
 const api={merge,update,parseLink};if(typeof module!=='undefined')module.exports=api;else root.VloadProfiles=api;
})(globalThis);
