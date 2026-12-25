'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {Readable}=require('node:stream');
const {sessionStore,siteOrigin,mediaAllowed}=require('./daily.cjs');
const {candidate,updater,writeChecked,verify}=require('./updates.cjs');
test('Tor-only launch discards arguments and never loads ordinary modules, even on errors',()=>{
  const source=fs.readFileSync(path.join(__dirname,'main.cjs'),'utf8');
  const run=require('node:vm').runInNewContext('(function(require,__dirname,process){'+source+'\n})');
  for(const mode of ['start','read-error','spawn-error','missing']){
    const events=[],loaded=[],exits=[],helper=[];
    const modules={
      'electron':{app:{enableSandbox(){},setName(){},exit:code=>exits.push(code)},dialog:{showErrorBox(){events.push('error')}}},
      'node:fs':{existsSync:()=>false,lstatSync:flag=>{
        assert.equal(path.basename(flag),'tor-start.on');
        if(mode==='read-error')throw Error('unavailable');
        return {};
      }},
      'node:path':path,
      'node:child_process':{spawn:(exe,args,options)=>{
        helper.push([path.basename(exe),...args]);
        assert.equal(options.stdio,'ignore');
        if(mode==='spawn-error')throw Error('failed');
        const child=new (require('node:events').EventEmitter)();
        child.unref=()=>{};
        const once=child.once.bind(child);
        child.once=(event,cb)=>{
          once(event,cb);
          if(event==='spawn')child.emit(mode==='missing'?'error':'spawn');
        };
        return child;
      }}
    };
    run(name=>{loaded.push(name);return modules[name]},__dirname,{
      env:{LOCALAPPDATA:__dirname},get argv(){throw Error('Unexpected URL access')}
    });
    assert.deepEqual(loaded,mode==='read-error'?['electron','node:fs','node:path']:Object.keys(modules));
    assert.deepEqual(helper,mode==='read-error'?[]:[['Library.exe','tor-start']]);
    assert.deepEqual(exits,[mode==='start'?0:1]);
    assert.equal(events.length,mode==='start'?0:1);
  }
});
test('Ordinary web requests reject onion targets before upgrades, including nested resource URLs',()=>{
  const {requestPolicy}=require('./daily.cjs');
  const source=fs.readFileSync(path.join(__dirname,'../newtab/address.js'),'utf8');
  const {webAddress,onionInput}=require('node:vm').runInNewContext(source+'\n;({webAddress,onionInput})',{URL});
  const decide=(url,method='GET',resourceType='xhr',strict=true,uploadData)=>
    requestPolicy({url,method,resourceType,uploadData},strict,webAddress,onionInput,null);
  for(const strict of [true,false]){
    for(const url of ['http://example.onion/','ws://example.onion/','https://site.example/image?path=abc%252eonion','https://user@site.example/']){
      for(const type of ['mainFrame','subFrame','image','webSocket','xhr'])assert.deepEqual(decide(url,'GET',type,strict),{cancel:true});
    }
  }
  assert.deepEqual(decide('http://site.example:8080/a?b=1','GET','mainFrame'),{redirectURL:'https://site.example:8080/a?b=1'});
  assert.deepEqual(decide('http://site.example/','HEAD'),{redirectURL:'https://site.example/'});
  assert.deepEqual(decide('http://site.example/','GET','xhr',false),{cancel:false});
  assert.deepEqual(decide('http://site.example/','GET','xhr',true,[{}]),{cancel:true});
  for(const method of ['POST','PUT','DELETE'])assert.deepEqual(decide('http://site.example/',method),{cancel:true});
  assert.deepEqual(decide('ws://site.example/'),{cancel:true});
  assert.deepEqual(decide('wss://site.example/'),{cancel:false});
  assert.deepEqual(decide('https://site.example/','POST'),{cancel:false});
});
const temp=t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'fox-daily-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  return root;
};
test('Recovery excludes uncommitted, non-web and internal tabs, strips search and bounds work',t=>{
  const dir=temp(t);
  const store=sessionStore(dir,{encryptString:s=>Buffer.from(s),decryptString:b=>b.toString()},u=>typeof u==='string'&&/^https:\/\//.test(u));
  const tabs=[{committed:'fox://ui/'},{committed:'file:///a'},{url:'https://example.org/'}];
  store.configure(true);store.save(tabs,tabs[1]);assert.equal(store.read(),null);
  for(let i=0;i<40;i++)tabs.push({committed:'https://example.org/'+i+'?private#skip'});
  store.save(tabs,tabs.at(-1));
  assert.equal(store.read().urls.length,32);assert.equal(store.read().index,31);
  assert.equal(store.read().urls[31],'https://example.org/39');
  fs.writeFileSync(path.join(dir,'tabs.bin'),'{"urls":["file:///a"],"index":0}');
  assert.throws(()=>store.read());
  store.configure(false);store.save(tabs,tabs[5]);assert.equal(store.read(),null);
});
test('Consent requires matching top-level secure origin and every requested device',()=>{
  const origin='https://meet.example.org:1234',grant={origin,video:true};
  const check=(kinds,details={},type='media')=>mediaAllowed(grant,type,origin+'/page',origin,{isMainFrame:true,...details},kinds);
  assert.ok(check(['video']));
  for(const kinds of [[],undefined,['audio'],['video','audio'],['unknown']])assert.ok(!check(kinds));
  for(const d of [{isMainFrame:false},{securityOrigin:'https://meet.example.org'},{requestingUrl:'https://other.example.org/'},{embeddingOrigin:origin}])assert.ok(!check(['video'],d));
  for(const type of ['notifications','display-capture','clipboard-read','geolocation'])assert.ok(!check(['video'],{},type));
  for(const url of ['http://example.org','fox://ui','file:///x','https://user@example.org',''])assert.equal(siteOrigin(url),'');
});
const hash='a'.repeat(64),name='FoxEdge-Labs-Setup.exe',current='2.0.0-alpha.1';
function release(tag){
  return {tag_name:tag,draft:false,prerelease:true,assets:[{name,state:'uploaded',digest:'sha256:'+hash,size:40,
    browser_download_url:'https://github.com/WaterBoss11/fireedge/releases/download/'+tag+'/'+name}]};
}
test('Update channel excludes stable releases, drafts, downgrades and untrusted assets',()=>{
  const row=release('v2.0.0-alpha.10');
  assert.equal(candidate([release('v1.4.2'),release('v2.0.0-alpha.1'),{...row,draft:true},{...row,prerelease:false}],current),null);
  assert.equal(candidate([row,release('v2.0.0-alpha.2')],current).product,'2.0.0.10');
  for(const override of [{digest:''},{browser_download_url:'https://example.org/file'},{size:2**30},{name:'FoxEdge-Setup.exe'}])
    assert.throws(()=>candidate([{...row,assets:[{...row.assets[0],...override}]}],current));
});
test('Download size, checksum and unsigned update gates',async t=>{
  const root=temp(t),item={size:3,hash:require('node:crypto').createHash('sha256').update('abc').digest('hex')};
  const write=value=>writeChecked(Readable.from([Buffer.from(value)]),path.join(root,value),item);
  await write('abc');
  for(const value of ['a','def','abcd'])await assert.rejects(write(value));
  const channel=updater(root,()=>assert.fail('Unsigned check ran'),current,false);
  assert.equal(channel.state.enabled,false);
  channel.start();channel.automatic(true);await channel.check();assert.equal(await channel.install(),false);
});
if(process.argv[2])test('Windows explicitly reports NotSigned for the unsigned CI package',async()=>{
  await assert.rejects(verify(path.resolve(process.argv[2]),'2.0.0.1',hash,hash),/Untrusted Windows package: 3$/);
});
