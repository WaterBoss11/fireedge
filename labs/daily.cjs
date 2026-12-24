'use strict';
const fs=require('node:fs'),path=require('node:path');

function cleanAddress(value,valid){
  if(!valid(value))return '';
  const url=new URL(value);
  url.hash='';url.search='';
  return url.href;
}

// Only remember committed web addresses. Never serialize page state, titles,
// POST data, extension pages, pending loads, the wallet or the browser shell.
function sessionStore(root,storage,valid){
  const file=path.join(root,'tabs.bin'),temp=file+'.tmp',flag=path.join(root,'restore.on');
  const enabled=()=>fs.existsSync(flag);
  const clear=()=>{for(const f of [file,temp])fs.rmSync(f,{force:true})};
  function configure(on){
    if(on)fs.writeFileSync(flag,'1');
    else{fs.rmSync(flag,{force:true});clear()}
  }
  function save(tabs,active){
    if(!enabled())return;
    const entries=tabs.filter(t=>valid(t.committed));
    const start=Math.max(0,entries.indexOf(active)-31);
    const selected=entries.slice(start,start+32);
    const data={urls:selected.map(t=>cleanAddress(t.committed,valid)),index:Math.max(0,selected.indexOf(active))};
    if(!data.urls.length)return clear();
    const bytes=storage.encryptString(JSON.stringify(data));
    fs.writeFileSync(temp,bytes,{flush:true});
    fs.renameSync(temp,file);
  }
  function read(){
    if(!enabled()){clear();return null}
    fs.rmSync(temp,{force:true});
    if(!fs.existsSync(file))return null;
    if(fs.statSync(file).size>1024*1024)throw Error('Invalid saved session');
    const data=JSON.parse(storage.decryptString(fs.readFileSync(file)));
    if(!Array.isArray(data?.urls)||!data.urls.length||data.urls.length>32||
        !Number.isInteger(data.index)||data.index<0||data.index>=data.urls.length||
        data.urls.some(u=>!u||u!==cleanAddress(u,valid)))throw Error('Invalid saved session');
    return data;
  }
  return {enabled,configure,clear,save,read};
}

function siteOrigin(raw){
  try{
    const u=new URL(raw);
    if(u.username||u.password)return '';
    if(u.protocol==='https:'||(u.protocol==='http:'&&['127.0.0.1','[::1]','localhost'].includes(u.hostname)))return u.origin;
  }catch{}
  return '';
}
function mediaAllowed(grant,permission,page,origin,details,requested){
  if(!grant||permission!=='media'||details?.isMainFrame!==true||details.embeddingOrigin)return false;
  if(!grant.origin||siteOrigin(page)!==grant.origin||siteOrigin(origin)!==grant.origin)return false;
  for(const source of [details.requestingUrl,details.securityOrigin]){
    if(source!==undefined&&siteOrigin(source)!==grant.origin)return false;
  }
  return Array.isArray(requested)&&requested.length>0&&requested.every(
    kind=>['video','audio'].includes(kind)&&grant[kind]===true);
}
// Run before any upgrade so a rejected address cannot be retried as HTTPS.
// This only governs the ordinary site session, never the separate Tor Browser.
function requestPolicy(request,httpsOnly,valid,onionInput,popup){
  const deny={cancel:true},allow={cancel:false};
  try{
    const url=new URL(request.url);
    if(request.resourceType==='mainFrame'&&(!popup||request.url!==popup)&&!valid(request.url))return deny;
    if(['chrome-extension:','data:','blob:','about:'].includes(url.protocol))return allow;
    if(!['http:','https:','ws:','wss:'].includes(url.protocol)||url.username||url.password||
       onionInput(url.hostname)||onionInput(request.url))return deny;
    if(!httpsOnly)return allow;
    if(url.protocol==='ws:')return deny;
    if(url.protocol==='http:'){
      if(!['GET','HEAD'].includes(request.method)||request.uploadData?.length)return deny;
      url.protocol='https:';
      return {redirectURL:url.href};
    }
    return allow;
  }catch{return deny}
}
module.exports={sessionStore,siteOrigin,mediaAllowed,requestPolicy};
