'use strict';
const {app, BrowserWindow, WebContentsView, ipcMain, session, protocol, safeStorage, dialog, Menu} = require('electron');
const fs=require('node:fs'), path=require('node:path');
const {webAddress,destination,onionInput}=require('./newtab/address.js');
const library=require('./import.cjs');
app.enableSandbox();
app.setName('FoxEdge Labs');
const storeBuild=fs.existsSync(path.join(__dirname,'store-build.json'));
const root=path.join(process.env.LOCALAPPDATA,storeBuild?'FoxEdge Labs Store':'FoxEdge Labs');
const existing=!storeBuild&&fs.existsSync(path.join(process.env.LOCALAPPDATA,'FoxEdge','DesktopProfile'));
fs.mkdirSync(path.join(root,'Profile'),{recursive:true});
app.setPath('userData',path.join(root,'Profile'));
app.setPath('sessionData',app.getPath('userData'));
protocol.registerSchemesAsPrivileged([{scheme:'fox',privileges:{standard:true,secure:true,supportFetchAPI:true}}]);
const ui='fox://ui/index.html';
const welcome=path.join(root,'welcome-v1.done'), historyFile=path.join(root,'visits.bin');
const optout=path.join(root,'history.off');
let win,sites,active,panel='',popup,visits=[],locked=false,serial=0;
const tabs=[],closed=[],downloads=[];
const valid=url=>typeof url==='string'&&url.length<=8192&&/^https?:\/\//i.test(url)&&!!webAddress(url);
// Windows passes a link, never a search or a file. Apply the same policy
// on both sides of the single-instance handoff.
function externalLink(value){
  if(storeBuild||!valid(value)||/[\s"]/.test(value))return null;
  const url=webAddress(value);
  return valid(url)?url:null;
}
function launchLink(args){
  const marker=args.indexOf('--foxedge-link');
  if(marker<0)return null;
  const rest=args.slice(marker+1);
  if(rest[0]==='--')rest.shift();
  return rest.length===1?externalLink(rest[0]):null;
}
const pendingLinks=[];
let acceptingLinks=false;
function receiveLink(value){
  const url=externalLink(value);
  if(!url)return;
  if(!acceptingLinks||panel==='welcome'){
    if(pendingLinks.length<16)pendingLinks.push(url);
    return;
  }
  tab(url);
}
function deliverLinks(){
  if(!acceptingLinks||panel==='welcome')return;
  for(const url of pendingLinks.splice(0))tab(url);
}
function remember(){
  if(locked)throw Error('History locked');
  const temp=historyFile+'.tmp';
  fs.writeFileSync(temp,safeStorage.encryptString(JSON.stringify(visits)));
  fs.renameSync(temp,historyFile);
}
function saveVisit(w,url){
  if(locked||!valid(url)||fs.existsSync(optout))return;
  const parsed=new URL(url);
  parsed.hash='';parsed.search='';
  const link=parsed.href;
  visits=[{url:link,time:Date.now()},...visits.filter(v=>v.url!==link)].slice(0,2000);
  try{remember()}catch{locked=true;visits=[]}
}
function serve({url}){
  const u=new URL(url),name=u.pathname.slice(1);
  const types={html:'text/html',css:'text/css',js:'text/javascript',woff2:'font/woff2',png:'image/png'};
  if(u.host!=='ui'||!/^((newtab|welcome|wallet)\/)?[\w-]+\.(js|css|html|woff2|png)$/.test(name))return new Response(null,{status:404});
  try{return new Response(fs.readFileSync(path.join(__dirname,name)),{headers:{
    'content-type':types[name.split('.').pop()],
    'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
    'x-content-type-options':'nosniff'
  }})}catch{return new Response(null,{status:404})}
}
function notify(){
  if(!win||win.isDestroyed()||!active)return;
  const w=active.view?.webContents;
  win.webContents.send('state',{
    tabs:tabs.map(t=>({id:t.id,title:t.title})),current:active.id,
    home:!w,storeBuild,panel,url:active.url,error:active.error,
    canBack:!!w,canNext:!!w?.navigationHistory.canGoForward()||!!active.forward,
    recording:!fs.existsSync(optout),locked,
    downloads:panel==='downloads'?downloads:[],maximized:win.isMaximized()
  });
}
function size(){
  if(!active?.view||!win||win.isDestroyed())return;
  const [width,height]=win.getContentSize();
  active.view.setBounds({x:0,y:88,width,height:Math.max(0,height-88)});
}
function display(t,screen=''){
  if(active?.view)active.view.setVisible(false);
  if(panel==='welcome'&&screen!=='welcome')library.close();
  active=t;panel=screen;
  if(t.view&&!panel&&!t.error){size();t.view.setVisible(true);t.view.webContents.focus()}
  else win.webContents.focus();
  notify();
}
function drop(t){
  if(!t.view)return;
  const view=t.view;
  t.view=null;
  win.contentView.removeChildView(view);
  view.webContents.close();
}
function tab(url){
  const t={id:++serial,title:'New tab',url:''};
  tabs.push(t);display(t);
  if(url)go(url);
}
function remove(t){
  if(!t)return;
  const pos=tabs.indexOf(t);
  if(!locked&&!fs.existsSync(optout)&&valid(t.url))closed.unshift(t.url);
  closed.length=Math.min(20,closed.length);
  drop(t);tabs.splice(pos,1);
  if(!tabs.length)tab();
  else if(t===active)display(tabs[Math.min(pos,tabs.length-1)]);
  else notify();
}
function home(){
  const t=active;
  t.forward=t.url;drop(t);
  Object.assign(t,{title:'New tab',url:'',error:''});display(t);
}
function shortcut(w){
  w.on('before-input-event',(event,input)=>{
    if(input.type!=='keyDown'||input.isComposing)return;
    const key=input.key.toLowerCase();
    let action;
    if(input.control&&!input.alt){
      const map=input.shift?{i:'welcome',t:'restore',tab:'prevTab',y:'resume',p:'tor',o:'library',delete:'privacy'}:
        {t:'new',w:'close',l:'focus',r:'reload',h:'history',j:'downloads',d:'pin',tab:'nextTab',',':'privacy'};
      action=Object.hasOwn(map,key)?map[key]:undefined;
    }else if(input.alt)action=({arrowleft:'back',arrowright:'next',home:'home'})[key];
    else if(key==='f5')action='reload';
    if(!action)return;
    event.preventDefault();
    if(panel==='welcome')return;
    setImmediate(()=>dispatch(action).catch(failed));
  });
}
function failed(){if(win&&!win.isDestroyed())win.webContents.send('key','error')}
function newView(t){
  const view=t.view=new WebContentsView({webPreferences:{session:sites,sandbox:true,nodeIntegration:false,
    contextIsolation:true,webSecurity:true,webviewTag:false,allowRunningInsecureContent:false,devTools:false}});
  view.setVisible(false);
  win.contentView.addChildView(view);
  const w=view.webContents;
  const alive=()=>t.view===view;
  shortcut(w);
  w.setWindowOpenHandler(({url,disposition})=>{
    if(alive()&&t===active&&!panel&&valid(url)&&['foreground-tab','background-tab','new-window'].includes(disposition))
      setImmediate(()=>{if(alive()&&!panel)tab(url)});
    return {action:'deny'};
  });
  for(const name of ['will-navigate','will-redirect'])w.on(name,(e,url)=>{
    if(!valid(url)&&url!==popup)e.preventDefault();
  });
  function update(url,record){
    if(!alive())return;
    t.url=url===popup?'Resume':url;
    t.title=url===popup?'YouTube resume':valid(url)?new URL(url).host:'Page';
    t.error='';
    if(record)saveVisit(w,url);
    notify();
  }
  w.on('did-start-navigation',e=>{if(e.isMainFrame&&(valid(e.url)||e.url===popup))update(e.url,false)});
  w.on('did-navigate',(_e,url,code)=>update(url,code>=200&&code<400));
  w.on('did-navigate-in-page',(_e,url,main)=>{if(main)update(url,true)});
  w.on('page-title-updated',(_e,title)=>{if(alive()){t.title=title.slice(0,100);notify()}});
  const error=()=>{
    if(!alive())return;
    t.error='This page couldn’t open. Check the address or try reloading.';
    view.setVisible(false);notify();
  };
  w.on('did-fail-load',(_e,code,_message,_url,main)=>{if(main&&code!==-3)error()});
  w.on('render-process-gone',error);
  return w;
}
function go(url){
  if(!valid(url)&&(!popup||url!==popup))throw Error('Invalid URL');
  const t=active;
  const w=t.view?.webContents||newView(t);
  t.error='';t.forward=null;t.url=url===popup?'Resume':url;
  display(t);w.loadURL(url).catch(()=>{});
}
async function dispatch(name,value){
  const t=active,w=t.view?.webContents,nav=w?.navigationHistory;
  if(panel==='welcome'&&!['pick','drop','commit','finish','min','max','exit'].includes(name))return;
  switch(name){
    case 'new':tab();win.webContents.send('key','focus');break;
    case 'tab':{const target=tabs.find(i=>i.id===value);if(target)display(target);break}
    case 'close':remove(value?tabs.find(i=>i.id===value):t);break;
    case 'restore':if(closed.length)tab(closed.shift());break;
    case 'nextTab':case 'prevTab':display(tabs[(tabs.indexOf(t)+(name==='nextTab'?1:-1)+tabs.length)%tabs.length]);break;
    case 'address':{const url=destination(value);if(!url)return false;go(url);return true}
    case 'visit':if(valid(value))go(value);else throw Error('Unsupported address');break;
    case 'newLink':if(valid(value))tab(value);break;
    case 'focus':win.webContents.focus();win.webContents.send('key','focus');break;
    case 'pin':if(valid(t.url)){const data={title:t.title,url:t.url};tab();win.webContents.send('key',{pin:data})}break;
    case 'home':home();break;
    case 'back':if(panel)display(t);else if(nav?.canGoBack())nav.goBack();else home();break;
    case 'next':if(nav?.canGoForward())nav.goForward();else if(t.forward)go(t.forward==='Resume'?popup:t.forward);break;
    case 'reload':if(w){t.error='';display(t);w.reload()}else win.webContents.send('key','reload');break;
    case 'min':win.minimize();break;
    case 'max':if(win.isMaximized())win.unmaximize();else win.maximize();break;
    case 'exit':win.close();break;
    case 'resume':if(!popup)throw Error('Resume unavailable');tab(popup);break;
    case 'wallet':case 'history':case 'privacy':case 'downloads':case 'welcome':display(t,name);break;
    case 'defaultApps':
      if(!storeBuild&&panel==='privacy')
        await require('electron').shell.openExternal('ms-settings:defaultapps?registeredAppUser=FoxEdge%20Labs');
      break;
    case 'getVisits':return visits;
    case 'record':
      if(value===false){
        fs.writeFileSync(optout,'');
        closed.length=0;
      }else if(value===true)fs.rmSync(optout,{force:true});
      notify();break;
    case 'clearHistory':case 'clearCookies':{
      const cookies=name==='clearCookies';
      const choice=await dialog.showMessageBox(win,{message:cookies?'Clear cookies from FoxEdge Labs? This signs you out of many sites.':'Clear your Labs visits? Imported items stay in your library.',
        buttons:['Cancel','Clear'],defaultId:0,cancelId:0});
      if(choice.response!==1)return false;
      if(cookies){await sites.clearStorageData({storages:['cookies']});await sites.cookies.flushStore()}
      else{fs.rmSync(historyFile,{force:true});fs.rmSync(historyFile+'.tmp',{force:true});visits=[];closed.length=0;locked=false}
      notify();return true;
    }
    case 'tor':
      if(storeBuild){
        const answer=await dialog.showMessageBox(win,{message:'Tor Browser is a separate application. This preview does not install it or route tabs through Tor.',
          detail:'Open the Tor Project website over your normal internet connection? No site address or other tabs will be forwarded.',
          buttons:['Cancel','Visit website'],defaultId:0,cancelId:0});
        if(answer.response===1)tab('https://www.torproject.org/');
        break;
      }
      // The standalone edition includes the existing optional component dialog.
    case 'library':{const url=await library.show(name);if(valid(url))tab(url);break}
    case 'pick':case 'drop':case 'commit':if(panel==='welcome')return library.request(name,value);break;
    case 'finish':if(panel==='welcome'){fs.writeFileSync(welcome,'1');display(t);deliverLinks()}break;
  }
}
function restrict(s){
  s.setPermissionRequestHandler((_wc,_perm,reply)=>reply(false));
  s.setPermissionCheckHandler(()=>false);
  s.setDevicePermissionHandler(()=>false);
  s.setDisplayMediaRequestHandler((_request,respond)=>respond({}));
  s.setSpellCheckerEnabled(false);
}
async function boot(){
  Menu.setApplicationMenu(null);
  protocol.handle('fox',serve);
  restrict(session.defaultSession);
  // The shell reads only packaged resources via the fox scheme.
  session.defaultSession.webRequest.onBeforeRequest(
    {urls:['http://*/*','https://*/*','ws://*/*','wss://*/*']},
    (_request,respond)=>respond({cancel:true}));
  sites=session.fromPartition('persist:sites');
  restrict(sites);
  sites.webRequest.onBeforeRequest((request,cb)=>{
    let block=true;
    try{
      const u=new URL(request.url);
      block=!['http:','https:','ws:','wss:','chrome-extension:','data:','blob:','about:'].includes(u.protocol)||!!u.username||!!u.password||onionInput(u.hostname);
      if(request.resourceType==='mainFrame')block=!valid(request.url)&&request.url!==popup;
    }catch{}
    cb({cancel:block});
  });
  sites.on('will-download',(event,item)=>{
    if(!valid(item.getURL())){event.preventDefault();return}
    const record={name:item.getFilename(),state:'Waiting for save location'};
    downloads.unshift(record);downloads.splice(50);notify();
    item.on('updated',(_e,status)=>{record.state=status==='progressing'?Math.round(item.getReceivedBytes()/1024)+' KB':status;if(panel==='downloads')notify()});
    item.once('done',(_e,status)=>{record.state=status;notify()});
  });
  try{
    const ext=await sites.extensions.loadExtension(path.join(__dirname,'resume'));
    popup='chrome-extension://'+ext.id+'/popup.html';
  }catch{popup=null}
  if(fs.existsSync(historyFile)){
    try{visits=JSON.parse(safeStorage.decryptString(fs.readFileSync(historyFile)))}
    catch{locked=true;visits=[]}
  }
  app.on('certificate-error', (event,_contents,_url,_error,_cert,reply)=>{
    event.preventDefault();
    reply(false);
  });
  win=new BrowserWindow({width:1170,height:805,minWidth:780,minHeight:560,show:false,frame:false,
    backgroundColor:'#101014',title:'FoxEdge Labs',icon:path.join(__dirname,'newtab','edge-256.png'),
    webPreferences:{preload:path.join(__dirname,'preload.cjs'),nodeIntegration:false,contextIsolation:true,sandbox:true,
      webSecurity:true,webviewTag:false,devTools:false,additionalArguments:existing?['--fox-existing-app']:[]}});
  const wc=win.webContents;
  wc.on('will-navigate',e=>e.preventDefault());
  wc.on('will-frame-navigate',e=>{if(![ui,'fox://ui/newtab/index.html','fox://ui/welcome/index.html'].includes(e.url))e.preventDefault()});
  wc.setWindowOpenHandler(()=>({action:'deny'}));
  shortcut(wc);
  ipcMain.handle('ui',(event,...args)=>{
    if(event.sender!==wc||event.senderFrame!==wc.mainFrame||event.senderFrame.url!==ui)throw Error('Unauthorized');
    return dispatch(...args);
  });
  win.on('resize',size).on('maximize',notify).on('unmaximize',notify);
  win.on('closed',()=>{library.close();for(const t of tabs)t.view?.webContents.close();win=null;app.quit()});
  await win.loadURL(ui);
  const firstVisit=!fs.existsSync(welcome);
  tab(firstVisit?undefined:pendingLinks.shift());
  if(firstVisit)display(active,'welcome');
  acceptingLinks=true;
  deliverLinks();
  win.show();
}
const initialLink=launchLink(process.argv);
if(!app.requestSingleInstanceLock({link:initialLink}))app.quit();
else{
  receiveLink(initialLink);
  app.on('second-instance',(_event,_argv,_cwd,data)=>{
    receiveLink(data?.link);
    if(win&&!win.isDestroyed()){
      if(win.isMinimized())win.restore();
      win.focus();
    }
  });
  app.whenReady().then(boot).catch(()=>{dialog.showErrorBox('FoxEdge Labs','Could not start the test profile. Please extract the entire folder and try again.');app.quit()});
}
