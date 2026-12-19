'use strict';
function enhanceSNIPreferences(){
 for(const label of $('sni-fields').querySelectorAll('label')){
  const control=label.querySelector('input,textarea,select');if(!control)continue;
  if(!label.dataset.preference){
   const title=label.firstChild.textContent;label.firstChild.remove();label.dataset.preference='true';label.className='preference-row';const text=document.createElement('span');text.className='sni-preference-text';const heading=document.createElement('span');heading.className='preference-title';heading.textContent=title;const summary=document.createElement('span');summary.className='preference-summary';text.append(heading,summary);label.prepend(text);
   control.setAttribute('aria-label',title);
   if(control.type==='checkbox'){control.setAttribute('role','switch');}
   else {
    control.hidden=true;const button=document.createElement('button');button.type='button';button.className='secondary';button.textContent='Edit';button.setAttribute('aria-label',title);label.append(button);
    button.onclick=e=>{e.preventDefault();const dialog=document.createElement('dialog');dialog.className='preference-dialog';const form=document.createElement('form'),h=document.createElement('h2');h.textContent=title;const input=control.cloneNode(true);input.removeAttribute('id');input.hidden=false;input.value=control.value;const actions=document.createElement('div');actions.className='actions';const cancel=document.createElement('button'),save=document.createElement('button');cancel.type='button';cancel.textContent='Cancel';save.type='submit';save.textContent='OK';actions.append(cancel,save);form.append(h,input,actions);dialog.append(form);document.body.append(dialog);const close=()=>{dialog.close();dialog.remove();button.focus();};cancel.onclick=close;dialog.oncancel=e=>{e.preventDefault();close();};form.onsubmit=e=>{e.preventDefault();control.value=input.value;enhanceSNIPreferences();close();};dialog.showModal();input.focus();};
   }
  }
  label.querySelector('.preference-summary').textContent=control.type==='checkbox'?'':control.value||'Not set';
 }
}
document.addEventListener('DOMContentLoaded',enhanceSNIPreferences);
