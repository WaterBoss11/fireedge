'use strict';
const {spawn} = require('node:child_process');
const path = require('node:path');
const {createInterface} = require('node:readline');
const kinds = ['Bookmarks','History','Passwords'];
let worker, waiting, modal;
function launch(mode){
  return spawn(path.join(__dirname,'Library.exe'),[mode],{windowsHide:false,stdio:['pipe','pipe','ignore']});
}
function close(){
  if(worker)worker.stdin.end();
  worker=null;
  if(waiting)waiting.reject(new Error('Closed'));
  waiting=null;
}
function start(){
  const child=worker=launch('wizard');
  const done=()=>{if(worker===child)close()};
  child.on('error',done).on('close',done);
  child.stdin.on('error',done);
  createInterface({input:child.stdout}).on('line',text=>{
    if(worker!==child||!waiting)return;
    const {resolve,reject}=waiting;waiting=null;
    if(text==='saved'){close();return resolve(true)}
    if(text==='cancel'||text==='removed')return resolve(null);
    if(!/^\d+ \d+ \d+ \d+$/.test(text))return reject(new Error('Invalid export'));
    const [add,duplicates,conflicts,invalid]=text.split(' ').map(Number);
    resolve({add,duplicates,conflicts,invalid});
  });
}
function request(name,value){
  const keys=name==='commit'?value:[value];
  if(waiting||modal||!['pick','drop','commit'].includes(name)||!Array.isArray(keys)||
     !keys.length||keys.length>3||!keys.every(k=>kinds.includes(k)))throw new Error('Invalid command');
  if(!worker&&name==='drop')return;
  if(!worker)start();
  return new Promise((resolve,reject)=>{
    waiting={resolve,reject};
    worker.stdin.write([name,...keys].join(' ')+'\n');
  });
}
function show(mode){
  if(worker||modal||!['library','tor'].includes(mode))throw new Error('Window busy');
  return new Promise((resolve,reject)=>{
    const child=modal=launch(mode);
    let text='';
    child.stdout.setEncoding('utf8').on('data',s=>{
      text+=s;
      if(mode==='library'&&text.trim()==='clipboard-pending'){
        if(modal===child)modal=null;
        resolve('');
      }
    });
    child.on('error',reject).on('close',code=>{
      if(modal===child)modal=null;
      if(code)reject(new Error('Window unavailable'));
      else resolve(mode==='library'?text.trim():'');
    });
  });
}
module.exports={request,close,show};
