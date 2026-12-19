'use strict';
(function(root){
 const clone=v=>v===undefined?undefined:JSON.parse(JSON.stringify(v));
 const get=(o,p)=>p.split('.').reduce((v,k)=>v?.[k],o);
 function editor(container,doc,schema,initial,onchange,options){
  const resolve=VloadForms.resolver(doc);let current=clone(initial);
  const read=()=>options.read?options.read():current;
  const chosen=()=>VloadForms.pick(schema,read(),resolve);
  function fieldSchema(path){let s=chosen(),value=read();for(const k of path.split('.')){s=VloadForms.pick(s,value,resolve);s=s.type==='array'?s.items:s.properties?.[k];if(!s)return null;value=value?.[k];}return resolve(s);}
  function set(data,path,value){const parts=path.split('.');let node=data;for(let i=0;i<parts.length-1;i++){const k=parts[i];if(['__proto__','prototype','constructor'].includes(k))throw Error('Invalid field');if(node[k]===undefined){node[k]=/^\d+$/.test(parts[i+1])?[]:{};if(k==='tls'&&fieldSchema('tls')?.properties?.enabled)node[k]={enabled:true,insecure:false};if(k==='multiplex')node[k]={enabled:false,protocol:'h2mux',max_connections:1,min_streams:4,padding:false};if(k==='utls')node[k]={enabled:true};if(k==='obfs'&&data.type==='hysteria2')node[k]={type:'salamander'};}node=node[k];}const key=parts.at(-1);if(value===undefined)delete node[key];else node[key]=clone(value);}
  function commit(path,value){
   const next=clone(read());
   if(path==='$naiveProtocol')next.quic=value==='quic';
   else if(path==='$serverPorts'){
    const ports=String(value).split(',').map(p=>p.trim().replace('-',':'));if(!ports.length||ports.length>64||ports.some(p=>!/^\d+(:\d+)?$/.test(p)||p.split(':').some(n=>+n<1||+n>65535)||(p.includes(':')&&+p.split(':')[0]>+p.split(':')[1])))throw Error('Use ports or ranges from 1 to 65535, separated by commas.');
    if(ports.length===1&&!ports[0].includes(':')){next.server_port=Number(ports[0]);delete next.server_ports;}else{next.server_ports=ports;delete next.server_port;}
   }else if(path==='$ocServer'||path==='$ocPort'){
    const url=new URL(next.server.includes('://')?next.server:'https://'+next.server);
    if(path==='$ocServer'){const host=new URL('https://'+value);if(host.username||host.password||host.port||host.pathname!=='/'||host.search||host.hash)throw Error('Enter the server hostname only.');url.hostname=host.hostname;}else url.port=String(value);
    next.server=url.toString();if(url.pathname==='/'&&!read().server.endsWith('/'))next.server=next.server.replace(/\/$/,'');
   }else if(path==='$tlsMode'){
    if(value!=='tls'&&next.tls?.snispoof)throw Error('Disable SNISpoof before changing to Reality or unencrypted transport.');
    if(value==='none')delete next.tls;
    else {next.tls={...next.tls,enabled:true};if(value==='reality')next.tls.reality={...next.tls.reality,enabled:true};else delete next.tls.reality;}
   }else if(path==='$network'){
    if(value==='tcp')delete next.transport;
    else if(next.transport?.type!==value){const types=VloadForms.variants(fieldSchema('transport'),resolve);const s=types.find(x=>x.properties?.type?.const===value);if(!s)throw Error('Unsupported network');const old=next.transport||{};next.transport=VloadForms.initial(s,resolve);for(const[k,v]of Object.entries(old))if(k!=='type'&&s.properties?.[k])next.transport[k]=v;}
   }else set(next,path,value);
   onchange(next);current=next;draw();
  }
  function draw(){
   container.replaceChildren();container.classList.add('android-profile-editor');const outbound=read(),groups=new Map(),used=new Set();
   const rows=options.layouts[outbound.type]||[];
   for(const spec of rows){
    let path=spec.path,s=fieldSchema(path),value=get(outbound,path);
    if(used.has(path))continue;
    if(path==='$naiveProtocol'){s={type:'string',enum:['https','quic']};value=outbound.quic?'quic':'https';}
    else if(path==='$serverPorts'){s={type:'string'};value=outbound.server_ports?.join(', ')||String(outbound.server_port||443);}
    else if(path==='$ocServer'||path==='$ocPort'){let url;try{url=new URL(outbound.server.includes('://')?outbound.server:'https://'+outbound.server);}catch{continue;}s=path==='$ocServer'?{type:'string'}:{type:'integer',minimum:1,maximum:65535};value=path==='$ocServer'?url.hostname:Number(url.port||(url.protocol==='http:'?80:443));}
    else if(path==='$network'){
     const transport=fieldSchema('transport');if(!transport)continue;
     const networks=VloadForms.variants(transport,resolve).map(v=>v.properties?.type?.const).filter(Boolean);
     s={type:'string',enum:['tcp',...networks]};value=outbound.transport?.type||'tcp';
    }else if(path==='$tlsMode'){
     if(!fieldSchema('tls'))continue;
     s={type:'string',enum:['none','tls',...(fieldSchema('tls.reality')?['reality']:[])]};value=!outbound.tls?.enabled?'none':outbound.tls.reality?.enabled?'reality':'tls';
    }else{
     if(!s||'const'in s)continue;
     if(path.startsWith('transport.')&&!outbound.transport)continue;
     if(path.startsWith('tls.')&&!outbound.tls)continue;
     if(path.startsWith('tls.reality.')&&!outbound.tls?.reality?.enabled)continue;
     if(path.startsWith('tls.ech.')&&!outbound.tls?.enabled)continue;
     if(path==='multiplex.protocol')value??='h2mux';
    }
    used.add(path);const title=spec.title.startsWith('@')?VloadForms.title(path.split('.').at(-1)):spec.title;
    if(value===undefined&&s.type==='boolean')value=false;
    const category=spec.category||'Server Settings';if(!groups.has(category))groups.set(category,[]);groups.get(category).push({path,s,value,title,summary:spec.summary});
   }
   for(const [title,fields] of groups){
    const section=document.createElement('div');container.append(section);const properties={},values={},labels={},summaries={};
    for(const f of fields){properties[f.path]=f.s;if(f.value!==undefined)values[f.path]=f.value;labels[f.path]=f.title;if(f.s.type==='boolean'&&f.summary)summaries[f.path]=f.summary;}
    VloadForms.editor(section,doc,{type:'object',properties},values,(next,path)=>{if(path.length)commit(path[0],next[path[0]]);},{title,flatRoot:true,order:fields.map(x=>x.path),labels,summaries,error:options.error});
   }
   const advanced=document.createElement('details');advanced.className='profile-advanced';const summary=document.createElement('summary');summary.textContent='Advanced settings';advanced.append(summary);const fields=document.createElement('div');advanced.append(fields);container.append(advanced);
   let loaded=false;advanced.addEventListener('toggle',()=>{if(!advanced.open||loaded)return;loaded=true;VloadForms.editor(fields,doc,schema,read(),(next,path)=>{if(!path.length)return;commit(path.join('.'),path.reduce((v,k)=>v?.[k],next));},{title:'Additional connection options',fixedType:true,error:options.error,skip:(path,key)=>['snispoof','engine','override_android_vpn','netns','protect_path'].includes(key)||used.has([...path,key].join('.'))});});
  }
  draw();return {value:()=>clone(read()),commit};
 }
 root.VloadProfileUI={editor};
})(globalThis);
