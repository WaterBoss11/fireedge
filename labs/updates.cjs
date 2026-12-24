'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {spawn}=require('node:child_process');
const {Readable,Transform}=require('node:stream');
const {pipeline}=require('node:stream/promises');

// Fill only in a reviewed signing change. No environment, site or feed overrides.
const publisherPin='';
const repo='WaterBoss11/fireedge';
const assetName='FoxEdge-Labs-Setup.exe';
const api='https://api.github.com/repos/'+repo+'/releases?per_page=30';
const hex=/^[0-9a-f]{64}$/;
const limit=320*1024*1024;
function parts(version){
  const m=/^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})-alpha\.([1-9]\d{0,4})$/.exec(version);
  if(!m||m[1]!=='2'||m.slice(1).some(i=>Number(i)>65535))return null;
  return m.slice(1).map(Number);
}
function newer(a,b){
  const i=a.findIndex((v,j)=>v!==b[j]);
  return i>=0&&a[i]>b[i];
}
function candidate(rows,current){
  let latest=parts(current),result=null;
  if(!latest||!Array.isArray(rows))throw Error('Invalid release data');
  for(const row of rows){
    if(row?.prerelease!==true||row.draft!==false||typeof row.tag_name!=='string'||!row.tag_name.startsWith('v'))continue;
    const version=row.tag_name.slice(1),values=parts(version);
    if(!values||!newer(values,latest))continue;
    latest=values;
    const url='https://github.com/'+repo+'/releases/download/v'+version+'/'+assetName;
    const matches=row.assets?.filter(a=>a.name===assetName)||[],a=matches[0];
    if(matches.length!==1||a.state!=='uploaded'||a.browser_download_url!==url||
        !Number.isSafeInteger(a.size)||a.size<1||a.size>limit||!/^sha256:[a-f0-9]{64}$/.test(a.digest))
      throw Error('Invalid update metadata');
    result={version,url,hash:a.digest.slice(7),size:a.size,product:values.join('.')};
  }
  return result;
}
async function releaseData(signal){
  const res=await fetch(api,{redirect:'error',credentials:'omit',signal});
  if(res.status!==200)throw Error('Update check failed');
  let length=0;const chunks=[];
  for await(const chunk of res.body){
    if((length+=chunk.length)>2097152)throw Error('Oversized response');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function download(item,signal){
  let res=await fetch(item.url,{redirect:'manual',credentials:'omit',signal});
  if(res.status===302){
    const target=new URL(res.headers.get('location'));
    await res.body?.cancel();
    if(target.origin!=='https://release-assets.githubusercontent.com'||target.username||target.password)throw Error('Unexpected asset host');
    res=await fetch(target,{redirect:'error',credentials:'omit',signal});
  }
  if(res.status!==200)throw Error('Download failed');
  return Readable.fromWeb(res.body);
}
async function writeChecked(stream,file,item){
  const digest=crypto.createHash('sha256');
  let size=0;
  const check=new Transform({transform(bytes,_,done){
    size+=bytes.length;
    if(size>item.size)return done(Error('Unexpected size'));
    digest.update(bytes);done(null,bytes);
  }});
  await pipeline(stream,check,fs.createWriteStream(file,{flags:'wx'}));
  if(size!==item.size||digest.digest('hex')!==item.hash)throw Error('Wrong update digest');
}

// Windows validates the embedded signature and trust chain. Require the reviewed
// publisher, timestamp, product and version as well as the exact release digest.
// Recheck under a read lock after the browser exits, before invoking setup.
const verifyCommand=String.raw`
$ErrorActionPreference='Stop'
$stage=10
try {
if($env:FOX_WAIT){Wait-Process -Id ([int]$env:FOX_WAIT) -Timeout 60 -ErrorAction SilentlyContinue
 if(Get-Process -Id ([int]$env:FOX_WAIT) -ErrorAction SilentlyContinue){exit 2}}
$file=$env:FOX_PACKAGE
$stage=11
$stream=[IO.File]::Open($file,'Open','Read','Read')
try {
  $stage=12
  $sig=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file
  if($sig.Status -eq 'NotSigned'){[Environment]::Exit(3)}
  if($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or !$sig.TimeStamperCertificate){[Environment]::Exit(7)}
  $stage=13
  $pin=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($sig.SignerCertificate.RawData)).Replace('-','')
  if($pin -ne $env:FOX_PIN){exit 4}
  $meta=[Diagnostics.FileVersionInfo]::GetVersionInfo($file)
  if($meta.ProductName -cne 'FoxEdge Labs' -or $meta.ProductVersion -cne $env:FOX_PRODUCT){exit 5}
  if($env:FOX_DIGEST -and (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $env:FOX_DIGEST){exit 6}
  if($env:FOX_WAIT){Start-Process -FilePath $file -WorkingDirectory ([IO.Path]::GetDirectoryName($file)) -Wait}
  else{[Console]::WriteLine('Verified FoxEdge Labs')}
} finally {$stream.Dispose()}
} catch {
  [Console]::WriteLine($_.Exception.GetType().Name)
  [Environment]::Exit($stage)
}
`;
function verify(file,product,hash,pin,launch=false){
  if(process.platform!=='win32'||!hex.test(pin)||!path.isAbsolute(file)||!/^\d+(\.\d+){3}$/.test(product)||
    (hash&&!hex.test(hash))||(launch&&!hash))throw Error('Missing update trust policy');
  return new Promise((resolve,reject)=>{
    const exe=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
    const env={...process.env,FOX_PACKAGE:file,FOX_PRODUCT:product,FOX_DIGEST:hash||'',FOX_PIN:pin,FOX_WAIT:launch?String(process.pid):''};
    // Load the OS modules for Windows PowerShell, even under a PowerShell 7 host.
    for(const key of Object.keys(env))if(key.toLowerCase()==='psmodulepath')delete env[key];
    env.PSModulePath=path.join(path.dirname(exe),'Modules');
    const child=spawn(exe,['-NoProfile','-NonInteractive','-Command',verifyCommand],{
      stdio:launch?'ignore':['ignore','pipe','ignore'],windowsHide:true,detached:launch,timeout:launch?0:45000,env
    });
    child.once('error',reject);
    if(launch)child.once('spawn',()=>{child.unref();resolve()});
    else{
      let output='';
      child.stdout.on('data',chunk=>{output+=chunk.toString('utf8')});
      child.once('close',code=>{
        if(code===0&&output.trim()==='Verified FoxEdge Labs')return resolve();
        const reason=/^[a-zA-Z]+Exception$/.test(output.trim())?' '+output.trim():'';
        reject(Error('Untrusted Windows package: '+code+reason));
      });
    }
  });
}
function updater(root,notify,current,storeBuild){
  const off=path.join(root,'updates.off');
  const enabled=!storeBuild&&hex.test(publisherPin)&&!!parts(current);
  const state={enabled,auto:enabled&&!fs.existsSync(off),busy:false,ready:false,
    status:enabled?'Ready to check for signed updates.':'Updates locked until a signed Labs build is available.'};
  let staged,controller;
  async function check(){
    if(!enabled||state.busy||staged)return;
    state.busy=true;state.status='Checking for signed updates…';notify();
    let dir;
    controller=new AbortController();
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(180000)]);
    try{
      await verify(path.join(__dirname,'Library.exe'),parts(current).join('.'),'',publisherPin);
      const item=candidate(await releaseData(signal),current);
      if(!item){state.status='No newer Labs alpha found.';return}
      state.status='Downloading and checking '+item.version+'…';notify();
      dir=fs.mkdtempSync(path.join(root,'update-'));
      const file=path.join(dir,assetName);
      await writeChecked(await download(item,signal),file,item);
      await verify(file,item.product,item.hash,publisherPin);
      signal.throwIfAborted();
      staged={file,item};state.ready=true;state.status='Verified '+item.version+'. Save your work before restarting.';
    }catch{state.status='Could not verify an update. Your installation is unchanged.'}
    finally{
      if(dir&&!staged)try{fs.rmSync(dir,{recursive:true,force:true})}catch{}
      state.busy=false;controller=null;notify();
    }
  }
  function automatic(on){
    if(!enabled||typeof on!=='boolean')return;
    if(on)fs.rmSync(off,{force:true});else{fs.writeFileSync(off,'');controller?.abort()}
    state.auto=on;notify();if(on)void check();
  }
  function start(){
    if(!enabled)return;
    const run=()=>{if(state.auto)void check()};
    setTimeout(run,30000).unref();setInterval(run,6*3600000).unref();
  }
  async function install(){
    if(!enabled||!staged||state.busy)return false;
    state.busy=true;notify();
    const {file,item}=staged;
    try{
      await verify(file,item.product,item.hash,publisherPin);
      await verify(file,item.product,item.hash,publisherPin,true);
      return true;
    }catch{state.busy=false;state.status='Update blocked. Verification failed.';state.ready=false;staged=null;notify();return false}
  }
  return {state,start,check,automatic,install};
}
module.exports={updater,candidate,writeChecked,verify};
