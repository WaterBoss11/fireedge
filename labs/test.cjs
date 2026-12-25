// Appended only to the disposable test copy after packaging.
const assert=require('node:assert/strict');
const http=require('node:http');
const log=message=>fs.appendFileSync(process.env.LABS_LOG,message+'\n');
if(process.env.LABS_PASS==='5')app.commandLine.appendSwitch('use-fake-device-for-media-stream');
let recoveryPrompts=0;
if(process.env.LABS_PASS==='6')dialog.showMessageBox=async(options)=>{
  assert.equal(options.message,'Restore 3 saved web tabs?');
  recoveryPrompts++;
  return {response:1};
};
dialog.showErrorBox=(_t,body)=>{log("Boot failed "+body);app.exit(1)};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const js=code=>win.webContents.executeJavaScript(code,true);
async function wait(check,message){
  for(let i=0;i<100;i++){
    try{if(await check())return}catch{}
    await sleep(100);
  }
  throw Error('Timeout: '+message);
}
async function checkReceivePanel(){
  const resetWallet=()=>js('!document.querySelector("#walletText").value && !document.querySelector("#walletCode").width && !document.querySelector("#walletCode").height && document.querySelector("#walletCode").hidden && document.querySelector("#walletCopy").disabled && !document.querySelector("#compared").checked && document.querySelector("#walletResult").hidden');
  const empty=async()=>await resetWallet() && await js('!document.querySelector("#publicAddress").value');
  await dispatch('wallet');
  await wait(()=>js('!document.querySelector("#wallet").hidden && !document.querySelector("#walletCheck").disabled'),'wallet module');
  assert.ok(await empty(),'Expected empty wallet on first open or restart');
  await js('document.querySelector("#publicAddress").value="4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";document.querySelector("#walletCheck").click()');
  assert.ok(await js('!document.querySelector("#walletResult").hidden && document.querySelector("#walletCode").width>100 && document.querySelector("#walletCopy").disabled'));
  assert.equal(await js('document.querySelector("#walletCode").hidden'),true);
  const sampleAddress=await js('document.querySelector("#publicAddress").value');
  await js('document.querySelector("#compared").click()');
  assert.equal(await js('document.querySelector("#walletCopy").disabled'),false);
  assert.equal(await js('document.querySelector("#walletCode").hidden'),false);
  // Reference 196x196 Monero QR decoded independently with ZBar to the exact
  // public example. Compare every displayed grayscale pixel, including margins.
  const raster=await js(`(()=>{
    const c=document.querySelector("#walletCode");
    if(c.width!==196||c.height!==196)return null;
    const data=c.getContext("2d").getImageData(0,0,c.width,c.height).data;
    const pixels=[];
    for(let i=0;i<data.length;i+=4){
      if(data[i]!==data[i+1]||data[i]!==data[i+2]||data[i+3]!==255)return null;
      pixels.push(data[i]);
    }
    return pixels;
  })()`);
  assert.ok(raster);
  assert.equal(require('node:crypto').createHash('sha256').update(Buffer.from(raster)).digest('hex'),
    'f669f5fca451a2c5ad77a40b810b4356bfaa5029d0b916f98a437bd987775a6c');
  log('PASS Windows QR pixels match independently decoded public XMR example');
  await js('document.querySelector("#compared").click()');
  assert.ok(await js('document.querySelector("#walletCode").hidden && document.querySelector("#walletCopy").disabled'));
  await js('document.querySelector("#compared").click()');
  await js('document.querySelector("#chain").value="BTC";document.querySelector("#chain").dispatchEvent(new Event("change"))');
  assert.ok(await resetWallet());
  assert.equal(await js('document.querySelector("#publicAddress").value.length'),0);
  await js('document.querySelector("#chain").value="XMR";document.querySelector("#chain").dispatchEvent(new Event("change"))');
  const prepareWallet=()=>js('document.querySelector("#publicAddress").value='+JSON.stringify(sampleAddress)+';document.querySelector("#walletCheck").click();document.querySelector("#compared").click()');
  await prepareWallet();
  assert.equal(await js('document.querySelector("#walletCopy").disabled'),false);
  await js('document.querySelector("#publicAddress").value="";document.querySelector("#publicAddress").dispatchEvent(new Event("input"))');
  assert.ok(await resetWallet());
  await prepareWallet();
  assert.equal(await js('document.querySelector("#walletText").value===document.querySelector("#publicAddress").value'),true);
  log('Wallet network switch, address edit and copy gating passed');
  await dispatch('back');
  await wait(()=>js('!document.querySelector("#publicAddress").value && !document.querySelector("#walletText").value && !document.querySelector("#walletCode").width'),'wallet cleared');
  assert.ok(await resetWallet());
  log('Wallet QR, copy confirmation and panel cleanup passed');
  await dispatch('wallet');
  await wait(()=>js('!document.querySelector("#wallet").hidden'),'reopen wallet');
  assert.ok(await empty(),'Previous confirmation or address survived reopen');
  await prepareWallet();
  assert.ok(await js('!document.querySelector("#walletCode").hidden && !document.querySelector("#walletCopy").disabled'));
  await dispatch('privacy');
  await wait(()=>js('!document.querySelector("#privacy").hidden && document.querySelector("#wallet").hidden'),'leave wallet for settings');
  assert.ok(await empty(),'Wallet values survived panel switch');
  await dispatch('back');
  log('PASS Offline wallet opened empty, rechecked and cleared on panel switch, launch '+process.env.LABS_PASS);
}
async function test(){
  let requests=0;
  const requested=[];
  const server=http.createServer((req,res)=>{
    requests++;
    requested.push(req.url);
    if(req.url==='/app'){
      res.setHeader('Content-Type','text/html');
      return res.end('<title>Offline fixture</title><form><input name="text"><button>Save</button></form><script>document.querySelector("form").onsubmit=e=>{e.preventDefault();localStorage.setItem("item",new FormData(e.target).get("text"));history.pushState({},"","/app/next")}</script>');
    }
    if(req.url==='/redirect'){res.writeHead(302,{Location:'/target'});return res.end()}
    if(req.url==='/json'){res.setHeader('Content-Type','application/json');return res.end('{"ok":true}')}
    if(req.url==='/set')res.setHeader('Set-Cookie','demo=ok; Max-Age=3600; Path=/; HttpOnly; SameSite=Lax');
    res.end('<title>Test link</title><p>'+(req.headers.cookie==='demo=ok'?'cookie ok':'empty')+'</p>');
  });
  await new Promise(r=>server.listen(27189,'127.0.0.1',r));
  const local='http://127.0.0.1:27189';
  const readyPage=url=>wait(()=>active?.url===url&&active.view?.webContents.getURL()===url&&!active.view.webContents.isLoading(),'page loaded '+new URL(url).pathname);
  if(process.env.LABS_PASS==='7'){
    await wait(()=>win&&active&&win.isVisible(),'restart for HTTPS preference');
    assert.equal(httpsOnly,true);
    await dispatch('privacy');
    await wait(()=>js('document.querySelector("#httpsOnly").checked'),'HTTPS opt-in preserved on restart');
    await js('document.querySelector("#httpsOnly").click()');
    await wait(()=>!httpsOnly,'HTTPS opt-out');
    assert.ok(!fs.existsSync(httpsFlag));
    await dispatch('visit',local+'/available');
    await readyPage(local+'/available');
    assert.ok(requested.includes('/available'));
    log('PASS HTTPS preference persisted across restart and explicit opt-out restored HTTP');
    await dispatch('torStartup');
    assert.equal(fs.existsSync(torStartup),false);
    await dispatch('privacy');
    await wait(()=>js('!document.querySelector("#torStartup").hidden'),'startup choice');
    let consent=0;
    dialog.showMessageBox=async(_,opts)=>{
      assert.equal(opts.defaultId,0);assert.equal(opts.cancelId,0);
      assert.equal(opts.buttons[1],'Enable and close Labs');
      return {response:consent};
    };
    await dispatch('torStartup');
    assert.equal(fs.existsSync(torStartup),false);
    downloads.push({state:'Downloading'});
    assert.equal(await dispatch('torStartup'),false);
    downloads.pop();
    consent=1;
    assert.equal(await dispatch('torStartup'),true);
    assert.equal(fs.readFileSync(torStartup,'utf8'),'1');
    const count=tabs.length;
    receiveLink(local+'/discarded');
    assert.equal(tabs.length,count);
    assert.equal(pendingLinks.length,0);
    server.close();
    log('PASS Tor-only startup requires Settings and consent, respects cancellation and active downloads, and drops pending links');
    log('PASS');
    return;
  }
  if(process.env.LABS_PASS==='6'){
    await readyPage(local+'/target');
    assert.equal(recoveryPrompts,1);
    assert.equal(tabs.length,3);
    assert.equal(active,tabs[1]);
    assert.equal(tabs.filter(t=>t.view).length,1);
    assert.ok(!requested.some(url=>url.startsWith('/sleep')));
    await dispatch('prevTab');await readyPage(local+'/sleep-one');
    assert.equal(tabs.filter(t=>t.view).length,2);
    assert.ok(!requested.includes('/sleep-two'));
    await dispatch('privacy');
    await dispatch('record',false);
    assert.equal(saved.enabled(),false);
    assert.ok(!fs.existsSync(path.join(root,'tabs.bin')));
    await dispatch('restoreTabs',true);
    assert.equal(saved.enabled(),false);
    await dispatch('back');await dispatch('nextTab');
    assert.ok(!fs.existsSync(path.join(root,'tabs.bin')));
    log('PASS Abrupt exit recovery, restored active tab, deferred background loads and opt-out purge');
    const web=active.view.webContents;
    const post=p=>web.executeJavaScript('fetch('+JSON.stringify(p)+',{method:"POST",body:"fixture"}).then(r=>r.ok,()=>false)');
    assert.equal(await post('/allowed'),true);
    assert.ok(requested.includes('/allowed'));
    assert.equal(await post('/image?name=example%2eonion'),false);
    assert.ok(!requested.some(url=>url.includes('/image?')));
    await dispatch('privacy');
    await wait(()=>js('!document.querySelector("#privacy").hidden'),'open privacy for HTTPS');
    await js('document.querySelector("#httpsOnly").click()');
    await wait(()=>httpsOnly,'HTTPS toggle on');
    await dispatch('back');
    assert.equal(await post('/blocked'),false);
    assert.ok(!requested.includes('/blocked'));
    await dispatch('visit',local+'/upgrade');
    await wait(()=>!!active.error,'no HTTP fallback on TLS failure');
    assert.ok(!requested.includes('/upgrade'));
    log('PASS Ordinary loopback traffic allowed, onion query blocked, HTTPS-only rejected cleartext POST and HTTP fallback');
    return finish();
  }
  await wait(()=>win&&active&&js('document.querySelectorAll(".tab").length===1'),'initial tab');
  if(process.env.LABS_PASS==='5'){
    assert.ok(!saved.enabled());
    await dispatch('privacy');
    await wait(()=>js('document.querySelector("#updateAuto").disabled && document.querySelector("[data-do=checkUpdates]").disabled'),'unsigned build locked');
    assert.equal(updates.state.enabled,false);
    await dispatch('checkUpdates');assert.equal(await updates.install(),false);
    log('PASS Unsigned Labs prevents live update checks and install');
    await dispatch('back');
    const started=performance.now();
    await dispatch('visit',local+'/app');await readyPage(local+'/app');
    const page=active.view.webContents;
    assert.equal(await page.executeJavaScript('fetch("/json").then(r=>r.json()).then(b=>b.ok)'),true);
    // Exercise user-initiated history, including Chromium's history-skip rules.
    const point=await page.executeJavaScript(`(()=>{
      document.querySelector('input').value='demo';
      const b=document.querySelector('button'),r=b.getBoundingClientRect();
      b.addEventListener('click',e=>window.trustedClick=e.isTrusted&&navigator.userActivation.isActive);
      return {x:Math.round(r.left+r.width/2),y:Math.round(r.top+r.height/2)};
    })()`);
    for(const type of ['mouseDown','mouseUp'])page.sendInputEvent({type,...point,button:'left',clickCount:1});
    await readyPage(local+'/app/next');
    assert.equal(await page.executeJavaScript('window.trustedClick'),true);
    assert.equal(page.navigationHistory.canGoBack(),true);
    assert.equal(await page.executeJavaScript('localStorage.getItem("item")'),'demo');
    await dispatch('back');await readyPage(local+'/app');
    await dispatch('next');await readyPage(local+'/app/next');
    log('PASS Form submission, SPA routing, back/forward, JSON fetch and site storage');
    await dispatch('visit',local+'/redirect');await readyPage(local+'/target');
    for(let i=0;i<5;i++){
      await dispatch('newLink',local+'/extra'+i);await readyPage(local+'/extra'+i);
    }
    const metrics=app.getAppMetrics();
    log('PERF 6 local tabs including fixture navigation '+Math.round(performance.now()-started)+' ms, summed working sets '+Math.round(metrics.reduce((n,m)=>n+m.memory.workingSetSize,0)/1024)+' MiB');
    for(let i=0;i<5;i++)await dispatch('close');
    assert.equal(tabs.length,1);assert.equal(active.view.webContents,page);
    const capture=kind=>page.executeJavaScript('(async()=>{try{const stream=await navigator.mediaDevices.getUserMedia('+JSON.stringify(kind)+');const kinds=stream.getTracks().map(t=>t.kind).sort().join(",");stream.getTracks().forEach(t=>t.stop());return kinds}catch(e){return e.name}})()',true);
    const camera={video:true},mic={audio:true};
    assert.equal(await capture(camera),'NotAllowedError');
    await dispatch('privacy');
    await wait(()=>js('!document.querySelector("#camera").disabled'),'device settings');
    const prompt=dialog.showMessageBox;
    let consent=0;
    dialog.showMessageBox=async(_,opts)=>{
      assert.equal(opts.defaultId,0);assert.ok(opts.detail.startsWith(local+'\n'));
      return {response:consent};
    };
    await dispatch('media','video');assert.ok(!active.grant);
    consent=1;
    await dispatch('media','video');assert.ok(active.grant.video);
    await dispatch('back');
    await wait(()=>win.isFocused(),'window focus for simulated devices');
    assert.equal(await capture(camera),'video');
    assert.equal(await capture(mic),'NotAllowedError');
    await dispatch('newLink',local+'/second');await readyPage(local+'/second');
    assert.ok(!active.grant);
    assert.equal(await active.view.webContents.executeJavaScript('navigator.permissions.query({name:"camera"}).then(p=>p.state)'),'denied');
    await dispatch('close');
    await dispatch('privacy');await dispatch('media','audio');await dispatch('back');
    assert.equal(await capture({audio:true,video:true}),'audio,video');
    await dispatch('privacy');await dispatch('media','stop');
    await readyPage(local+'/target');
    assert.ok(page.isDestroyed());assert.ok(!active.grant);
    await dispatch('privacy');await dispatch('media','video');await dispatch('back');
    await dispatch('visit',local+'/leave');await readyPage(local+'/leave');
    assert.ok(!active.grant);
    dialog.showMessageBox=prompt;
    log('PASS Fake camera and microphone, denial, cancellation, per-device consent, tab isolation, revocation and navigation');
    await dispatch('privacy');await dispatch('record',true);
    await dispatch('restoreTabs',true);
    await dispatch('visit',local+'/sleep-one?omit=1#private');await readyPage(local+'/sleep-one?omit=1#private');
    await dispatch('newLink',local+'/target');await readyPage(local+'/target');
    await dispatch('newLink',local+'/sleep-two');await readyPage(local+'/sleep-two');
    await dispatch('prevTab');
    assert.deepEqual(saved.read(),{index:1,urls:['/sleep-one','/target','/sleep-two'].map(p=>local+p)});
    assert.ok(!fs.readFileSync(path.join(root,'tabs.bin')).includes('sleep-one'));
    log('PASS Encrypted tab snapshot before abrupt exit');
    log('PASS');
    app.exit(0);
    return;
  }
  win.webContents.on('console-message',(_,info)=>{if(info.level==='error')log('UI '+info.message)});
  const homeJS=s=>js('document.querySelector("#home").contentWindow.'+s);
  const wiz=s=>js('document.querySelector("#wizard").contentDocument.'+s);
  const click=selector=>wiz('querySelector("'+selector+'").click()');
  if(process.env.LABS_PASS==='4'){
    const loaded=url=>wait(async()=>active.url===url&&active.view&&!active.view.webContents.isLoading()&&
      await active.view.webContents.executeJavaScript('document.title==="Test link"'),'external link');
    const launch=url=>new Promise((resolve,reject)=>{
      const child=require('node:child_process').spawn(process.execPath,['--foxedge-link','--',url],{stdio:'ignore'});
      child.once('error',reject);
      child.once('exit',code=>code===0?resolve():reject(Error('Secondary launch failed')));
    });
    await loaded(local+'/from-app?test=1#section');
    const original=active;
    await launch(local+'/second');
    await loaded(local+'/second');
    assert.equal(tabs.length,2);
    assert.equal(tabs[0],original);
    await dispatch('welcome');
    await wait(()=>wiz('querySelector(".option")'),'open wizard before link');
    await launch(local+'/queued');
    await wait(()=>pendingLinks.length===1,'pending link');
    assert.equal(panel,'welcome');
    assert.equal(tabs.length,2);
    await click('#back');
    await loaded(local+'/queued');
    assert.equal(tabs.length,3);
    assert.equal(pendingLinks.length,0);
    assert.ok(fs.existsSync(optout));
    assert.equal(visits.length,0);
    assert.equal(fs.existsSync(historyFile),false);
    assert.equal(launchLink(['--foxedge-link','--','https://example.org/path']),'https://example.org/path');
    for(const item of ['file:///C:/Windows','http://example.onion/','a search','about:blank','https://user@example.org/'])
      assert.equal(launchLink(['--foxedge-link','--',item]),null);
    await dispatch('privacy');
    await wait(()=>js('!document.querySelector("#privacy").hidden && !document.querySelector("#webLinks").hidden && !!document.querySelector("[data-do=defaultApps]")'),'default apps control');
    log('PASS External links on cold start, running browser and onboarding, with history off');
    await dispatch('back');
    assert.equal(await js('document.querySelector("#route").textContent'),'Outside Tor');
    const current=active,prior=active.url,originalShow=library.show,modes=[];
    try{
      library.show=async(...args)=>{modes.push(args);return local+'/never-open'};
      await js('document.querySelector("#route").click()');
      await wait(()=>modes.length===1,'separate Tor control');
      assert.deepEqual(modes,[['tor']]);
      library.show=async()=>{throw Error('Canceled fixture')};
      await assert.rejects(dispatch('tor'),/Canceled fixture/);
      assert.equal(active,current);assert.equal(active.url,prior);assert.equal(tabs.length,3);
      assert.ok(!requested.includes('/never-open'));
    }finally{library.show=originalShow}
    log('PASS Tor control forwards no URL and never navigates the regular session on launcher output or failure');
    return finish();
  }
  await wait(async()=>await homeJS('document.querySelectorAll("a.tile").length')===(process.env.LABS_PASS==='1'?4:5),'shortcuts');
  assert.ok(popup,'resume extension');
  log('Chromium '+process.versions.chrome+' / Electron '+process.versions.electron);
  if(process.env.LABS_PASS==='3'){
    assert.equal(panel,'');
    assert.equal(locked,false);
    assert.ok(fs.existsSync(optout));
    assert.equal(visits.length,0);
    await dispatch('privacy');
    await wait(()=>js('!document.querySelector("#privacy").hidden && !document.querySelector("#record").checked'),'history still off');
    await dispatch('back');
    await dispatch('newLink',local+'/after-restart');
    await wait(()=>active.url===local+'/after-restart'&&active.view&&!active.view.webContents.isLoading(),'visit after restart');
    assert.equal(await active.view.webContents.executeJavaScript('document.title'),'Test link');
    await dispatch('close');
    assert.equal(closed.length,0);
    assert.equal(visits.length,0);
    assert.equal(locked,false);
    assert.equal(fs.existsSync(historyFile),false);
    assert.equal(fs.existsSync(historyFile+'.tmp'),false);
    log('PASS History opt-out survived restart, new visit and close without new history or restore entries');
    return finish();
  }
  if(process.env.LABS_PASS==='1'){
    await wait(()=>wiz('querySelectorAll(".option").length===3'),'first run');
    if(storeBuild)win.setContentSize(1440,900);
    await click('.option');await sleep(1000);
    const shot=await win.webContents.capturePage();
    if(storeBuild)fs.writeFileSync(process.env.LABS_LOG+'.welcome.png',shot.toPNG());
    fs.writeFileSync(process.env.LABS_LOG+'.jpg',shot.resize({width:880}).toJPEG(75));
    await click('.option:nth-child(2)');await sleep(150);await click('.option:nth-child(3)');await sleep(150);await click('#next');await sleep(300);
    await click('.option');
    await wait(()=>wiz('querySelector(".option b").textContent==="Replace"'),'bookmark picker');
    await click('.option:nth-child(2)');
    await wait(()=>wiz('querySelector(".option:nth-child(2) b").textContent==="Replace"'),'CSV picker');
    await click('.option:nth-child(3)');
    await wait(()=>wiz('querySelector("#next").disabled===false'),'History picker');
    await click('#next');await sleep(300);
    assert.match(await wiz('querySelector("#next").textContent'),/3 items/);
    assert.ok(!fs.existsSync(path.join(root,'Library.dpapi')));
    await click('#next');
    await wait(()=>wiz('querySelector("#next").textContent==="Start browsing"'),'commit');
    assert.ok(!fs.readFileSync(path.join(root,'Library.dpapi')).includes('private-demo'));
    await click('#next');await wait(()=>!panel,'finish');
    log('Welcome, category selection, native preview, explicit commit and DPAPI passed');
    if(storeBuild){
      await sleep(500);
      fs.writeFileSync(process.env.LABS_LOG+'.home.png',(await win.webContents.capturePage()).toPNG());
      await homeJS('document.getElementById("tune").click()');
      await sleep(420);
      fs.writeFileSync(process.env.LABS_LOG+'.shortcuts.png',(await win.webContents.capturePage()).toPNG());
      await homeJS('document.getElementById("settings").close()');
      await dispatch('privacy');await sleep(420);
      fs.writeFileSync(process.env.LABS_LOG+'.settings.png',(await win.webContents.capturePage()).toPNG());
      await dispatch('back');await sleep(150);
    }
    await homeJS('pinSite({title:"Test link",url:"'+local+'/set"})');
    await homeJS('document.querySelector("#edit").requestSubmit()');
  }else{
    assert.equal(panel,'');
    assert.ok(visits.some(v=>v.url===local+'/set'));
    assert.equal(fs.readFileSync(path.join(root,'visits.bin')).includes('127.0.0.1'),false);
    await dispatch('welcome');await wait(()=>wiz('querySelector(".option")'),'reopen welcome');
    await click('#back');await wait(()=>!panel,'skip');
    log('Relaunch kept history and respected onboarding skip');
  }
  await wait(()=>homeJS('document.querySelectorAll("a.tile").length===5'),'pin restored');
  await homeJS('document.querySelector("a.tile:last-of-type").click()');
  await wait(()=>active.url===local+'/set'&&active.view&&!active.view.webContents.isLoading(),'shortcut click');
  const web=active.view.webContents;
  await wait(()=>web.executeJavaScript('document.title==="Test link"'),'local page');
  assert.equal(await web.executeJavaScript('typeof require+":"+typeof window.fox'),'undefined:undefined');
  assert.notEqual(web.session,win.webContents.session);
  assert.equal(web.session.isSpellCheckerEnabled(),false);
  assert.equal(win.webContents.session.isSpellCheckerEnabled(),false);
  assert.equal(await web.executeJavaScript('navigator.permissions.query({name:"geolocation"}).then(p=>p.state)'),'denied');
  for(const name of ['camera','microphone','notifications']){
    const state=await web.executeJavaScript('navigator.permissions.query({name:'+JSON.stringify(name)+'}).then(p=>p.state)');
    assert.equal(state,'denied',name+' permission status');
  }
  log('PASS Local page reported denied camera, microphone and notification permissions');
  assert.equal(await web.executeJavaScript('typeof window.fox'), 'undefined');
  const projected=await web.executeJavaScript('location.origin');
  assert.equal(projected,local);
  log('Separate shell and site sessions, disabled spell checker and location denial passed');
  if(process.env.LABS_PASS==='2')assert.equal(await web.executeJavaScript('document.querySelector("p").textContent'),'cookie ok');
  await sites.cookies.flushStore();
  await wait(()=>visits.some(v=>v.url===local+'/set'),'history visit');
  web.sendInputEvent({type:'keyDown',keyCode:'H',modifiers:['control']});
  web.sendInputEvent({type:'keyUp',keyCode:'H',modifiers:['control']});
  await wait(()=>panel==='history'&&js('document.querySelector("li span").textContent.includes("127.0.0.1")'),'Ctrl H');
  await dispatch('back');
  await dispatch('pin');
  await wait(()=>homeJS('document.querySelector("#editor").open'),'Ctrl+D edit existing tile');
  await homeJS('document.querySelector("#editor").close()');
  await dispatch('close');
  await dispatch('new');assert.equal(tabs.length,2);
  await dispatch('prevTab');assert.equal(active.url,local+'/set');
  await dispatch('close');await dispatch('restore');
  await wait(()=>active.url===local+'/set'&&active.view&&!active.view.webContents.isLoading(),'reopened tab');
  const page=active.view.webContents, shell=win.webContents.session;
  const online=()=>page.executeJavaScript('fetch("/control",{cache:"no-store"}).then(r=>r.ok,()=>false)');
  await wait(online,'loopback control before offline mode');
  // Offline emulation alone can leave loopback reachable. Add a deny-only
  // test gate at a different stage from the app's onBeforeRequest policies.
  const filter={urls:['http://*/*','https://*/*','ws://*/*','wss://*/*']};
  const before=requests;
  try{
    for(const s of [shell,sites]){
      s.webRequest.onBeforeSendHeaders(filter,(_request,reply)=>reply({cancel:true}));
    }
    shell.enableNetworkEmulation({offline:true});
    sites.enableNetworkEmulation({offline:true});
    await wait(async()=>!(await online()),'offline loopback control');
    await checkReceivePanel();
    assert.equal(await online(),false);
    assert.equal(requests,before,'Local server received traffic during offline test');
  }finally{
    sites.disableNetworkEmulation();
    shell.disableNetworkEmulation();
    for(const s of [shell,sites])s.webRequest.onBeforeSendHeaders(null);
  }
  await wait(online,'loopback control after offline mode');
  assert.ok(requests>before);
  log('PASS First wallet open, validation and QR with HTTP and WS blocked in both sessions');
  await dispatch('resume');
  await wait(()=>active.view.webContents.executeJavaScript('document.querySelector("#status")?.textContent.includes("Play a regular")'),'Resume UI');
  assert.equal(await dispatch('address','example.onion'),false);
  assert.equal(await dispatch('address','file:///C:/Windows'),false);
  if(process.env.LABS_PASS==='2'){
    dialog.showMessageBox=async()=>({response:1});
    await dispatch('clearCookies');assert.equal((await sites.cookies.get({name:'demo'})).length,0);
    await dispatch('clearHistory');assert.equal(visits.length,0);
    saveVisit(null,local+'/test?sample=1#synthetic');
    assert.equal(visits[0].url,local+'/test');
    await dispatch('clearHistory');
    await dispatch('newLink',local+'/recorded');
    await wait(()=>active.url===local+'/recorded'&&active.view&&!active.view.webContents.isLoading(),'recorded tab');
    await dispatch('close');
    assert.ok(closed.length);
    await dispatch('record',false);
    assert.equal(closed.length,0);
    assert.deepEqual(visits.map(v=>v.url),[local+'/recorded']);
    await dispatch('clearHistory');
    saveVisit(null,local+'/private');
    assert.equal(visits.length,0);
    await dispatch('newLink',local+'/private');
    await wait(()=>active.view&&!active.view.webContents.isLoading()&&active.url===local+'/private','local visit with history off');
    await dispatch('close');
    assert.equal(closed.length,0);
    assert.equal(visits.length,0);
    assert.equal(fs.existsSync(historyFile),false);
    assert.equal(fs.existsSync(historyFile+'.tmp'),false);
    log('Query and fragment removal, history file cleanup and restore-list opt-out passed');
    log('Persistent cookie, cookie clearing, history clearing and opt-out passed');
  }
  log('Shortcut, tab switch, reopen, Ctrl+H, site isolation, Resume page and navigation restrictions passed');
  await finish();
  async function finish(){
    server.close();
    session.defaultSession.flushStorageData();
    await sleep(600);
    log('PASS');
    win.close();
  }
}
process.on('uncaughtException',e=>{log('ERROR '+e.stack);app.exit(1)});
process.on('unhandledRejection',e=>{log('ERROR '+e.stack);app.exit(1)});
if(app.hasSingleInstanceLock())app.whenReady().then(test).catch(e=>{log('FAIL '+e.stack);app.exit(1)});
