'use strict';
const fs=require('node:fs'),path=require('node:path');
if(process.env.RUNNER_ENVIRONMENT!=='github-hosted'||process.env.GITHUB_ACTIONS!=='true')throw Error('Hosted test only');
const marker=fs.readFileSync('sample.csv','utf8').trim().split(',').at(-1);
if(!/^private-demo-[a-f0-9]{32}$/i.test(marker))throw Error('Expected synthetic CSV');
const address=fs.readFileSync('labs/wallet/test.mjs','utf8').match(/const example='([^']+)'/)[1];
const tokens=[marker,address].flatMap(value=>['utf8','utf16le'].map(encoding=>Buffer.from(value,encoding)));
const overlap=Math.max(...tokens.map(t=>t.length))-1;
let count=0;
async function scan(filename) {
  const stat=fs.lstatSync(filename);
  if(stat.isDirectory()){
    for(const name of fs.readdirSync(filename))await scan(path.join(filename,name));
  }else if(stat.isFile()){
    let tail=Buffer.alloc(0);
    for await(const block of fs.createReadStream(filename)){
      const data=Buffer.concat([tail,block]);
      if(tokens.some(token=>data.includes(token)))throw Error('Found a plaintext test marker in '+path.basename(filename));
      tail=data.subarray(-overlap);
    }
    count++;
  }else throw Error('Unexpected fixture path');
}
(async()=>{
  await scan(process.argv[2]);
  await scan(process.env.LABS_LOG);
  if(fs.existsSync('dist/payload'))await scan('dist/payload');
  console.log('PASS No UTF-8 or UTF-16LE password or wallet test markers across '+count+' files');
})();
