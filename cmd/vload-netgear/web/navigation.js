'use strict';
const pages=['configuration','groups','routing','settings','logs','tools','about'];
function showPage(id){
 if(!activationReady||!pages.includes(id))return;
 for(const name of pages){const active=name===id;$('page-'+name).hidden=!active;$('tab-'+name).setAttribute('aria-selected',String(active));$('tab-'+name).tabIndex=active?0:-1;}
 notice('');
 $('add-profile-menu').open=false;
 $('page-title').textContent=id==='configuration'?'vload':$('tab-'+id).textContent;
 closeNavigation();
 window.scrollTo({top:0,behavior:'instant'});
}
function closeNavigation(){
 $('tab-navigation').hidden=true;$('navigation-scrim').hidden=true;
 $('navigation-menu').setAttribute('aria-expanded','false');
}
$('navigation-menu').addEventListener('click',()=>{
 const opening=$('tab-navigation').hidden;
 $('tab-navigation').hidden=!opening;$('navigation-scrim').hidden=!opening;
 $('navigation-menu').setAttribute('aria-expanded',String(opening));
 if(opening)$('tab-navigation').querySelector('[aria-selected="true"]').focus();
});
$('navigation-scrim').addEventListener('click',closeNavigation);
document.addEventListener('keydown',e=>{if(e.key==='Escape'){closeNavigation();$('navigation-menu').focus();}});
for(const id of pages){
 $('tab-'+id).addEventListener('click',()=>showPage(id));
 $('tab-'+id).addEventListener('keydown',e=>{
  if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End'].includes(e.key))return;e.preventDefault();
  const index=e.key==='Home'?0:e.key==='End'?pages.length-1:(pages.indexOf(id)+(['ArrowRight','ArrowDown'].includes(e.key)?1:-1)+pages.length)%pages.length;
  $('tab-'+pages[index]).focus();
 });
}
function arrangeAccount(active){
 (active?$('page-settings'):$('setup-container')).append($('identity-panel'));
 if(active)showPage('configuration');
}
$('logout').addEventListener('click',()=>arrangeAccount(false));
$('routing-apply').addEventListener('click',()=>$('apply-settings').click());
