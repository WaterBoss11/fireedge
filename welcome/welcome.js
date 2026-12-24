'use strict';
const $ = s => document.querySelector(s);
const host = window.parent.fox;
const types = [
  ['Bookmarks','Bookmark HTML from Chrome, Edge or Firefox','M6 4h12v17l-6-4-6 4Z'],
  ['Passwords','Password CSV from Chrome, Edge or Firefox','M15 15a6 6 0 1 0-6-6L3 15v6h4v-3h3v-3h5ZM16 8h.1'],
  ['History','Chrome history JSON from Google Takeout','M3 12a9 9 0 1 1 2 6M3 5v7h6m3-5v6l4 2'],
];
const selected = new Set(), files = new Map();
let step = 0, busy = false;
const total = () => [...files.values()].reduce((n,v)=>n+v.add,0);
function show(){
  const rows = $('#choices'), action = $('#next'), back = $('#back');
  rows.replaceChildren();
  $('#step').textContent = ['01   /   Personalize','02   /   Select files','03   /   Review','Setup complete'][step];
  document.querySelectorAll('#progress i').forEach((el,i)=>el.classList.toggle('filled',i<=step));
  $('h1').textContent = ['What do you want to bring?','Choose your exports','Ready to import?','You’re all set.'][step];
  $('#lead').textContent = [
    'Select what you’d like to import into this separate FoxEdge Labs profile. You can always come back later.',
    'Choose a file for each item. We’ll check it locally and show you the counts before saving.',
    'Existing items stay as they are. Only new entries will be added to your local library.',
    total().toLocaleString()+(total()===1?' item':' items')+' saved. Open the library with Ctrl + Shift + O to find them.'
  ][step];
  $('#note').textContent = [
    'This is a one-time import. Cookies stay in your old browser, so you’ll sign in again. There’s no cloud sync.',
    selected.has('Passwords')?'Password CSVs are readable by anyone with access. Use a private folder and delete the CSV after checking your import.':'Choose the original export, not a ZIP file. Your source files stay untouched.',
    'Your library is encrypted for this Windows account. Anyone using the unlocked account can view it in FoxEdge Labs.',
    selected.has('Passwords')?'Check the logins, then delete the original password CSV and empty it from the Recycle Bin.':'Press Ctrl + H for recent visits. Use Ctrl + D to pin a site to your new tab.'
  ][step];
  back.textContent=step===0?'Skip for now':'Back';
  back.hidden=step===3;
  action.textContent=['Continue','Review import','Import '+total().toLocaleString()+(total()===1?' item':' items'),'Start browsing'][step];
  action.disabled=[!selected.size,files.size!==selected.size,!total(),false][step];
  for (const [name,detail,d] of types){
    if(step && !selected.has(name))continue;
    const file = files.get(name);
    const row=document.createElement(step<2?'button':'div');
    row.className='option';
    row.innerHTML='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+d+'"/></svg><span>'+name+'<small></small></span><b></b>';
    if(!step)row.setAttribute('aria-pressed',selected.has(name));
    row.querySelector('small').textContent=step>=2?
      file.duplicates+' duplicates · '+file.conflicts+' conflicts · '+file.invalid+' unsupported':
      file?file.add.toLocaleString()+(file.add===1?' new item found':' new items found'):detail;
    row.querySelector('b').textContent=[selected.has(name)?'✓':'',file?'Replace':'Choose file',file?.add+' new',file?.add+' saved'][step];
    if(step<2)row.onclick=()=>run(async()=>{
      if(step===0){
        if(selected.has(name)){
          selected.delete(name);files.delete(name);await host.call('drop',name);
        }else selected.add(name);
      }else{
        const result=await host.call('pick',name);
        if(result)files.set(name,result);
      }
      show();rows.children[[...rows.children].findIndex(el=>el.querySelector('span').firstChild.data===name)]?.focus();
    });
    rows.append(row);
  }
  if(step===2&&!total())$('#note').textContent='No new items found. Go back to change the files or skip setup.';
}
function advance(to){
  step=to;show();$('h1').focus({preventScroll:true});
  if(!matchMedia('(prefers-reduced-motion: reduce)').matches)
    $('#body').animate([{opacity:0,transform:'translateX(14px)'},{opacity:1,transform:'none'}],{duration:240,easing:'ease-out'});
}
async function run(fn){
  if(busy)return;
  busy=true;$('#error').textContent='';document.body.setAttribute('aria-busy','true');
  try{await fn()}catch{ $('#error').textContent='Couldn’t complete that step. Check the file format, close other import windows and try again.' }
  finally{busy=false;document.body.removeAttribute('aria-busy')}
}
$('#back').onclick=()=>run(async()=>step?advance(step-1):host.call('finish'));
$('#next').onclick=()=>run(async()=>{
  if(step===3)return host.call('finish');
  if(step===2)await host.call('commit',[...selected]);
  advance(step+1);
});
if(host?.upgrade)$('#intro').textContent='Welcome back.';
show();
