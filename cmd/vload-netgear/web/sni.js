'use strict';
(function(root){
 const clone=v=>JSON.parse(JSON.stringify(v));
 let defaults=typeof module!=='undefined'?require('./sni-defaults.json'):null;
 const ranges={fake_ttl:[1,32],fake_delay_ms:[1,50],fragment_size:[16,4096],delay_ms:[0,200],max_candidates:[1,32],attempt_timeout_ms:[500,15000],total_timeout_ms:[500,60000],retry_after_seconds:[10,3600]};
 function setDefaults(d){defaults=clone(d);}
 function settings(raw={}){if(!defaults)throw Error('SNISpoof defaults are still loading.');if(raw.version!==undefined&&raw.version!==1)throw Error('Unsupported SNISpoof settings version.');return {...clone(defaults),...clone(raw),version:1};}
 function validate(o,s){
  if(!['vless','vmess','trojan','http','anytls','shadowtls'].includes(o.type)||!o.tls?.enabled||o.tls.reality?.enabled||o.transport?.type==='quic')throw Error('SNISpoof requires ordinary TLS over TCP, without Reality.');
  const real=o.tls.server_name||o.server;if(!real||real.includes(':')||/^[0-9.]+$/.test(real))throw Error('Enter your real domain in TLS server_name.');
  if(!['auto','sni','record','chunks','none'].includes(s.strategy))throw Error('Unknown fragmentation method.');
  if(s.fake_enabled && (typeof s.fake_sni!=='string'||s.fake_sni.length>253||!s.fake_sni.includes('.')||!s.fake_sni.split('.').every(v=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(v))))throw Error('Enter a valid fake SNI hostname.');
  for(const [k,[min,max]] of Object.entries(ranges))if(!Number.isInteger(s[k])||s[k]<min||s[k]>max)throw Error(k+' must be '+min+' to '+max+'.');
  for(const k of ['fake_enabled','fake_auto_ttl','require_ech','discover_cloudflare','diagnostics'])if(typeof s[k]!=='boolean')throw Error(k+' must be a boolean.');
  if(s.total_timeout_ms<s.attempt_timeout_ms)throw Error('Total timeout must cover one attempt.');
  if(typeof s.test_url!=='string'||!s.test_url.startsWith('https://'))throw Error('The check URL must use HTTPS.');
  const entries=String(s.candidate_ips||'').split(/[\s,;]+/).filter(Boolean);if(entries.length>32)throw Error('Use at most 32 candidate addresses.');
  for(const entry of entries){const [ip,prefix,...extra]=entry.split('/');const v6=ip.includes(':');let valid=false;try{valid=v6?new URL('http://['+ip+']/').hostname.length>0:/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)&&ip.split('.').every(n=>Number(n)<=255);}catch{}if(!valid||extra.length||(prefix!==undefined&&(!/^\d+$/.test(prefix)||Number(prefix)>(v6?128:32))))throw Error('Use valid numeric IP addresses or CIDRs.');}
  return entries;
 }
 function configure(outbound,raw){
  const o=clone(outbound),s=settings(raw),ips=validate(o,s),native={};
  for(const key of Object.keys(defaults))if(!['ech_config','test_url','candidate_ips'].includes(key))native[key]=s[key];
  native.candidate_ips=ips;o.tls.insecure=false;delete o.tls.fragment;delete o.tls.record_fragment;o.tls.snispoof=native;
  if(s.require_ech){o.tls.ech={enabled:true};const raw=String(s.ech_config||'').trim();if(raw)o.tls.ech.config=raw.startsWith('-----BEGIN')?raw.split(/\r?\n/):['-----BEGIN ECH CONFIGS-----',raw.replace(/\s/g,''),'-----END ECH CONFIGS-----'];}else delete o.tls.ech;
  return o;
 }
 function fromNative(o){const n=o.tls?.snispoof||{};let ech='';if(o.tls?.ech?.config)ech=Array.isArray(o.tls.ech.config)?o.tls.ech.config.join('\n'):o.tls.ech.config;return settings({...n,candidate_ips:Array.isArray(n.candidate_ips)?n.candidate_ips.join('\n'):n.candidate_ips||'',ech_config:ech});}
 function toggle(config,index,enabled,raw,metadata={}){
  const c=clone(config),meta=clone(metadata),o=c.outbounds[index];if(!o)throw Error('Select an outbound.');const key='outbound:'+(o.tag||index);meta.snispoof ||= {};const entry=meta.snispoof[key]||{};
  const s=settings(raw||entry.settings||fromNative(o));
  if(enabled){
   if(!entry.enabled&&!o.tls?.snispoof){entry.previous_tls={};for(const k of ['insecure','fragment','record_fragment','ech'])if(o.tls&&k in o.tls)entry.previous_tls[k]=clone(o.tls[k]);}
   c.outbounds[index]=configure(o,s);
  }else if(o.tls){delete o.tls.snispoof;if(entry.previous_tls){for(const k of ['insecure','fragment','record_fragment','ech']){delete o.tls[k];if(k in entry.previous_tls)o.tls[k]=clone(entry.previous_tls[k]);}}}
  entry.enabled=enabled;entry.settings=s;meta.snispoof[key]=entry;return {config:c,editor_settings:meta};
 }
 const api={setDefaults,settings,configure,fromNative,toggle,ranges};if(typeof module!=='undefined')module.exports=api;else root.VloadSNI=api;
})(globalThis);
