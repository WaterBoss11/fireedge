'use strict';
const fs=require('node:fs'),path=require('node:path');

// Keep this reviewed inventory separate from the downloaded build.
// Changes to packaged files must be reviewed alongside the build changes.
module.exports=function checkLayout(root){
  const expected=new Set(fs.readFileSync(path.join(__dirname,'artifact-files.txt'),'utf8').trim().split(/\r?\n/));
  const directories=new Set();
  for(const file of expected){
    if(!file || file.startsWith('/') || file.includes('..'))throw Error('Invalid inventory path');
    for(let dir=path.posix.dirname(file);dir!=='.';dir=path.posix.dirname(dir))directories.add(dir);
  }
  function walk(dir){
    for(const name of fs.readdirSync(path.join(root,dir))){
      const rel=path.posix.join(dir,name);
      const stat=fs.lstatSync(path.join(root,rel));
      if(stat.isDirectory() && directories.has(rel))walk(rel);
      else if(!stat.isFile() || !expected.delete(rel))throw Error('Unexpected entry in downloaded Labs artifact');
    }
  }
  walk('');
  if(expected.size)throw Error('Missing file in downloaded Labs artifact');
};
