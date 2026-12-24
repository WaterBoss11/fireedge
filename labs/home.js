// Bundled after the original new tab script in the trusted local frame only.
function openLink(event){
  const link=event.target.closest('a.tile');
  if(!link||event.button===2)return;
  event.preventDefault();
  window.parent.fox.call(event.ctrlKey||event.metaKey||event.button===1?'newLink':'visit',link.href);
}
byId('links').addEventListener('click',openLink);
byId('links').addEventListener('auxclick',openLink);
byId('search').addEventListener('submit',event=>{
  const url=destination(byId('q').value);
  if(url){event.preventDefault();event.stopImmediatePropagation();window.parent.fox.call('visit',url)}
},true);
window.pinSite=({title,url})=>{
  if(!webAddress(url))return;
  if(editor.open)editor.close();
  if(settings.open)settings.close();
  const existing=state.links.findIndex(item=>item.url===url);
  if(existing<0&&state.links.length>=10){
    settings.showModal();
    byId('prefsTitle').textContent='Remove a shortcut to add a new one';
    return;
  }
  edit(existing);
  if(existing<0){
    byId('url').value=url;
    byId('name').value=(title||new URL(url).hostname).slice(0,24);
  }
};
byId('edit').addEventListener('submit',()=>{
  if(!editor.open&&!state.show){state.show=true;save()}
});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&!editor.open&&!settings.open)byId('q').blur();
});
