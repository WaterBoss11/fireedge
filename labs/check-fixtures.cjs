'use strict';
const fs=require('node:fs'),path=require('node:path');
if(process.env.RUNNER_ENVIRONMENT!=='github-hosted'||process.env.GITHUB_ACTIONS!=='true')throw Error('Hosted test only');
// The upload gate and second runner receive only the packaged build. Check the
// fixed synthetic prefix without transferring a CSV or the random suffix.
const staged=process.argv[2]==='--staged';
const downloaded=staged||process.argv[2]==='--downloaded';
const artifactRoot=process.argv[3]||'dist';
const marker=downloaded?'private-demo-':fs.readFileSync('sample.csv','utf8').trim().split(',').at(-1);
if(!downloaded&&!/^private-demo-[a-f0-9]{32}$/i.test(marker))throw Error('Expected synthetic CSV');
const address=fs.readFileSync('labs/wallet/test.mjs','utf8').match(/const example='([^']+)'/)[1];
const tokens=[marker,address].flatMap(value=>['utf8','utf16le'].map(encoding=>Buffer.from(value,encoding)));
const overlap=Math.max(...tokens.map(t=>t.length))-1;
let count=0;
async function scan(filename) {
  const stat=fs.lstatSync(filename);
  if(stat.isDirectory()){
    for(const name of fs.readdirSync(filename))await scan(path.join(filename,name));
  }else if(stat.isFile()){
    if(downloaded && /\.(csv|dpapi|log|sqlite|db)$|^(cookies|login data|history|sample\.json|sample\.html|picker\.cs|test\.cjs)$/i.test(path.basename(filename)))
      throw Error('Unexpected test or profile file in downloaded build');
    let tail=Buffer.alloc(0);
    for await(const block of fs.createReadStream(filename)){
      const data=Buffer.concat([tail,block]);
      if(tokens.some(token=>data.includes(token)))throw Error('Found a plaintext test marker in scanned output');
      tail=data.subarray(-overlap);
    }
    count++;
  }else throw Error('Unexpected fixture path');
}
(async()=>{
  if(downloaded){
    if(fs.readdirSync(artifactRoot).sort().join('|')!=='FoxEdge-Labs-Setup.exe|SHA256SUMS.txt|payload')
      throw Error('Unexpected downloaded artifact layout');
    require('./check-layout.cjs')(artifactRoot);
    console.log('PASS '+(staged?'Staged':'Downloaded')+' files match the reviewed Labs inventory');
    await scan(artifactRoot);
    console.log('PASS '+(staged?'Staged artifact checked before upload':'Downloaded artifact checked before setup')+' for fixture files and plaintext markers across '+count+' files');
    return;
  }
  await scan(process.argv[2]);
  await scan(process.env.LABS_LOG);
  if(fs.existsSync('dist/payload'))await scan('dist/payload');
  console.log('PASS No UTF-8 or UTF-16LE password or wallet test markers across '+count+' files');
})();
