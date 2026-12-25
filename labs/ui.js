'use strict';
const $=s=>document.querySelector(s);
const icons={
 wallet:'M20 8H5a2 2 0 0 1 0-4h13v4M3 6v12a2 2 0 0 0 2 2h15V8M21 12h-5a2 2 0 0 0 0 4h5Z',
 back:'M20 12H4m7-7-7 7 7 7',next:'M4 12h16m-7-7 7 7-7 7',
 reload:'M20 10a8 8 0 1 0 0 5M20 4v6h-6',
 home:'M3 11 12 3l9 8m-16-1v11h5v-7h4v7h5V10',
 pin:'m12 2 3 6 7 1-5 5 1 7-6-3-6 3 1-7-5-5 7-1Z',
 resume:'M7 4v16l12-8Z',history:'M3 12a9 9 0 1 1 2 6M3 5v7h6m3-5v6l4 2',
 downloads:'M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4',
 library:'M3 6h7l2 2h9v12H3Z',privacy:'M3 7h6m4 0h8M3 17h11m4 0h3M9 4h4v6H9Zm5 10h4v6h-4Z'
};
for(const button of document.querySelectorAll('[data-do]')){
  const key=button.dataset.do;
  if(icons[key])button.innerHTML='<svg viewBox="0 0 24 24"><path d="'+icons[key]+'"/></svg>';
  if(button.title)button.setAttribute('aria-label',button.title);
  button.onclick=()=>call(key);
}
let last,timer,items=[],walletModule;
function walletPage(isOpen){
  $('#wallet').hidden=!isOpen;
  window.dispatchEvent(new Event('wallet-reset'));
  if(isOpen){
    walletModule??=import('./wallet/panel.js');
    walletModule.catch(()=>{$('#walletStatus').textContent='Wallet unavailable. Close this panel and restart Labs.'});
  }
}
function toast(text){
  $('#message').textContent=text;$('#message').hidden=false;
  clearTimeout(timer);timer=setTimeout(()=>$('#message').hidden=true,4000);
}
async function call(key,arg){
  try{
    const result=await fox.call(key,arg);
    if(key==='torStartup'&&result===false)toast('Finish or cancel your downloads before switching startup.');
    if(key==='clearCookies'&&result)toast('Cookies cleared.');
    if(key==='address'&&!result)toast('Check the address. Use a Tor window for .onion sites.');
  }catch{toast('Couldn’t open that item. Close other dialogs and try again.')}
}
const addr=$('#url');
$('#route').onclick=()=>call('tor');
$('#httpsOnly').onchange=e=>call('httpsOnly',e.target.checked);
addr.onfocus=()=>addr.select();
addr.onkeydown=e=>{if(e.key==='Escape'){addr.value=last.url;addr.blur()}};
document.addEventListener('keydown',e=>{
  if(last?.panel==='wallet'&&e.key==='Escape')call('back');
});
$('form').onsubmit=e=>{e.preventDefault();call('address',addr.value)};
$('#record').onchange=e=>call('record',e.target.checked);
$('#restoreTabs').onchange=e=>call('restoreTabs',e.target.checked);
$('#updateAuto').onchange=e=>call('autoUpdates',e.target.checked);
$('#camera').onclick=()=>call('media','video');
$('#mic').onclick=()=>call('media','audio');
$('#revoke').onclick=()=>call('media','stop');
const restoreDetails=$('#restoreDetails').textContent;
function settings(s){
  $('#torStartup').hidden=s.storeBuild;
  $('#httpsOnly').checked=s.httpsOnly;
  $('#siteLabel').textContent=s.mediaSite?
    s.mediaSite+' · This page only. Access can continue in the background until you reload, leave the page or stop it.':
    'Open a secure website to manage access for that page. Both devices are blocked by default.';
  $('#siteLabel').title=s.mediaSite;
  for(const [id,type,name] of [['camera','video','camera'],['mic','audio','microphone']]){
    const button=$('#'+id);
    button.disabled=!s.mediaSite||!!s.grant?.[type];
    button.textContent=s.grant?.[type]?name+' allowed':'Allow '+name;
  }
  $('#revoke').hidden=!s.grant;
  $('#restoreTabs').checked=s.restoreTabs;
  $('#restoreTabs').disabled=!s.recording||s.locked;
  $('#restoreDetails').textContent=s.sessionError?'Could not read or save these tabs. Turn recovery off to clear the saved copy.':restoreDetails;
  $('#updates').hidden=s.storeBuild;
  $('#buildInfo').textContent='FoxEdge Labs '+s.version+' · Chromium '+s.engine;
  $('#updateStatus').textContent=s.updates.status;
  $('#updateAuto').checked=s.updates.auto;
  $('#updateAuto').disabled=!s.updates.enabled;
  $('[data-do=checkUpdates]').disabled=!s.updates.enabled||s.updates.busy||s.updates.ready;
  $('[data-do=installUpdate]').hidden=!s.updates.ready;
  $('[data-do=installUpdate]').disabled=s.updates.busy;
}
function showList(){
  const list=$('ul');list.replaceChildren();
  const filter=$('#search').value.toLowerCase();
  const history=last.panel==='history';
  const rows=history?items.filter(v=>v.url.toLowerCase().includes(filter)):last.downloads;
  for(const row of rows){
    const cell=document.createElement('li'),label=document.createElement('span'),time=document.createElement('time');
    const line=history?document.createElement('button'):cell;
    label.textContent=history?row.url:row.name;
    time.textContent=history?new Date(row.time).toLocaleString():row.state;
    if(history){line.onclick=()=>call('visit',row.url);cell.append(line)}
    line.append(label,time);list.append(cell);
  }
  if(!rows.length)list.textContent=history?'No matching visits.':'No downloads this session.';
}
$('#search').oninput=showList;
fox.onChange(async s=>{
  const prev=last;last=s;
  if(prev?.panel!==s.panel)walletPage(s.panel==='wallet');
  if(s.storeBuild&&!prev){
    $('[data-do=tor]').firstChild.textContent='About Tor Browser ';
    $('#route').title='Regular tabs use your normal connection. About Tor Browser';
  }
  if(document.activeElement!==addr||s.current!==prev?.current||s.url!==prev?.url)addr.value=s.url;
  if(JSON.stringify(s.tabs)!==JSON.stringify(prev?.tabs)||prev?.current!==s.current){
    const tabs=$('#tabs');tabs.replaceChildren();
    for(const t of s.tabs){
      const slot=document.createElement('div'),label=document.createElement('button'),text=document.createElement('span'),close=document.createElement('button');
      slot.className='tab'+(s.current===t.id?' active':'');
      if(t.granted){
        const badge=document.createElement('strong');
        badge.textContent='●';badge.title='Camera or microphone allowed · Manage in Settings';
        slot.append(badge);
      }
      if(t.sleeping)slot.classList.add('sleeping');
      text.textContent=t.title;label.append(text);label.title=t.title;
      label.onclick=()=>call('tab',t.id);close.textContent='×';close.title='Close tab';
      close.onclick=()=>call('close',t.id);
      slot.onauxclick=e=>{if(e.button===1)call('close',t.id)};
      slot.append(label,close);tabs.append(slot);
    }
    $('.active')?.scrollIntoView({inline:'nearest'});
  }
  $('nav [data-do=back]').disabled=!s.canBack&&!s.panel;
  $('nav [data-do=next]').disabled=!s.canNext;
  $('[data-do=pin]').disabled=!s.url.startsWith('http');
  $('#home').hidden=!s.home||!!s.panel;
  if(s.panel==='welcome'&&!$('#wizard')){
    const frame=document.createElement('iframe');
    frame.title='Import browser data';frame.id='wizard';frame.src='welcome/index.html';document.body.append(frame);
    $('#home').inert=true;
  }else if(s.panel!=='welcome'){$('#wizard')?.remove();$('#home').inert=false}
  const page=s.panel||(s.error?'error':'');
  $('article').hidden=!page||page==='welcome';
  if($('article').hidden)return;
  $('h1').textContent=({wallet:'FireEdge Wallet',history:'History',privacy:'Settings',downloads:'Downloads',error:'Page unavailable'})[page];
  $('#lead').textContent=({wallet:'Make a QR code offline. Funds and keys stay in your existing wallet.',history:s.locked?'Saved history is unavailable. No new entries will be written.':'Recent addresses on this device. Find imported history in Saved items.',
    privacy:'FoxEdge Labs · Independent Chromium test build. The stable FoxEdge profile stays separate.',
    downloads:'This session only. Files stay in the folder you chose.',error:s.error})[page];
  $('#privacy').hidden=page!=='privacy';$('#record').checked=s.recording;
  $('#webLinks').hidden=s.storeBuild;
  if(page==='privacy')settings(s);
  $('#history').hidden=page!=='history';
  $('ul').hidden=!['history','downloads'].includes(page);
  if(page==='history'){
    if(prev?.panel!==page){$('#search').value='';$('#search').focus()}
    items=await fox.call('getVisits');
  }
  if(last===s&&!$('ul').hidden)showList();
});
fox.onKey(key=>{
  if(key==='focus'){addr.focus();addr.select()}
  else if(key==='reload')$('#home').contentWindow.location.reload();
  else if(key?.pin)$('#home').contentWindow.pinSite(key.pin);
  else toast('That action isn’t available right now.');
});
