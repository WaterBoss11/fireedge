'use strict';
const {contextBridge, ipcRenderer} = require('electron');
contextBridge.exposeInMainWorld('fox', {
  call: (name, value) => ipcRenderer.invoke('ui', name, value),
  onChange: fn => ipcRenderer.on('state', (_, state) => fn(state)),
  onKey: fn => ipcRenderer.on('key', (_, key) => fn(key)),
  upgrade: process.argv.includes('--fox-existing-app')
});
