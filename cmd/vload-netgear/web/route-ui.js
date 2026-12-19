'use strict';
function renderAndroidRoutes(container,doc,read,save){
 const resolve=VloadForms.resolver(doc),schema=resolve(doc.properties.route),rulesSchema=resolve(schema.properties.rules).items;
 const button=(text,action)=>{const b=document.createElement('button');b.type='button';b.className='secondary';b.textContent=text;b.onclick=action;return b;};
 const commit=route=>{save(route);draw();};
 function edit(index){
  const route=read(),original=route.rules?.[index],dialog=document.createElement('dialog');dialog.className='preference-dialog route-dialog';const title=document.createElement('h2');title.textContent=original?'Edit Route':'Create Route';const form=document.createElement('div'),actions=document.createElement('div');actions.className='actions';dialog.append(title,form,actions);let draft=structuredClone(original||{action:'route',outbound:route.final||'proxy'});
  VloadForms.editor(form,doc,rulesSchema,draft,next=>{draft=next;},{title:'Route',flatRoot:true,error:nativeError});
  const close=()=>{dialog.close();dialog.remove();};actions.append(button('Cancel',close),button('Apply',()=>{try{const next=structuredClone(read());next.rules ||= [];if(index===undefined)next.rules.push(draft);else next.rules[index]=draft;commit(next);close();}catch(e){notice(e.message);}}));dialog.oncancel=e=>{e.preventDefault();close();};document.body.append(dialog);dialog.showModal();
 }
 function draw(){
  container.replaceChildren();const route=read(),toolbar=document.createElement('div');toolbar.className='screen-toolbar';const title=document.createElement('h3');title.textContent='Routes';toolbar.append(title,button('Create Route',()=>edit()));container.append(toolbar);
  if(!route.rules?.length){const p=document.createElement('p');p.className='empty-profiles';p.textContent='No custom routes in this profile.';container.append(p);}
  for(const [index,rule]of (route.rules||[]).entries()){
   const card=document.createElement('article');card.className='route-card';const h=document.createElement('h3');h.textContent=rule.type==='logical'?'Logical route':rule.action==='reject'?'Block':rule.outbound||rule.action||'Route';const summary=document.createElement('p');summary.textContent=Object.entries(rule).filter(([k,v])=>!['type','action','outbound'].includes(k)&&['string','number','boolean'].includes(typeof v)||['domain','domain_suffix','ip_cidr','port','network','rule_set'].includes(k)&&Array.isArray(v)).slice(0,8).map(([k,v])=>VloadForms.title(k)+': '+(Array.isArray(v)?v.join(', '):v)).join('\n')||'All matching traffic';card.append(h,summary,button('Edit',()=>edit(index)),button('Delete',()=>{if(!confirm('Delete this route from the profile editor?'))return;const next=structuredClone(read());next.rules.splice(index,1);commit(next);}));container.append(card);
  }
  const advanced=document.createElement('details');advanced.className='profile-advanced';const summary=document.createElement('summary');summary.textContent='Advanced routing settings';advanced.append(summary);const fields=document.createElement('div');advanced.append(fields);container.append(advanced);let loaded=false;advanced.ontoggle=()=>{if(!advanced.open||loaded)return;loaded=true;VloadForms.editor(fields,doc,{...schema,properties:Object.fromEntries(Object.entries(schema.properties).filter(([k])=>k!=='rules'))},read(),(next,path)=>{const current=read();commit(path.length?VloadForms.setAt(current,path,path.reduce((v,k)=>v?.[k],next)):next);},{title:'Routing',error:nativeError});};
  container.append(button('Open profile editor to save',()=>{readSettings();showPage('configuration');}));
 }
 draw();
}
