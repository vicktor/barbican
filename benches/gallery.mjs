// Local benchmark client, driven by gallery.py. No external packages.
import http from 'node:http';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { once } from 'node:events';
import assert from 'node:assert/strict';

let input = '';
for await (const chunk of process.stdin) input += chunk;
const {urls, files, chrome, profile} = JSON.parse(input);
const paths = Object.keys(files);
const names = Object.keys(urls);
const ordered = round => round % 2 ? [...names].reverse() : names;
function quantile(sorted, q) { return sorted[Math.ceil(q * sorted.length) - 1]; }

function get(server, path, agent, count) {
  return new Promise((resolve, reject) => {
    const req = http.get(urls[server] + path, {agent, timeout: 5000}, res => {
      let bytes = 0;
      res.on('data', chunk => { bytes += chunk.length; });
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode !== 200 || bytes !== files[path].bytes) {
          reject(Error(server + ' incomplete response for ' + path));
          return;
        }
        count.requests++;
        if (req.reusedSocket) count.reused++;
        resolve();
      });
    });
    req.on('timeout', () => req.destroy(Error('request timeout')));
    req.on('error', reject);
  });
}
const trials = [];
async function trial(server, round, workload, clients, reuse, samples) {
  const agent = new http.Agent({keepAlive: reuse, maxSockets: clients * 4});
  const count = {requests: 0, reused: 0};
  const times = [];
  async function load() {
    await get(server, '/', agent, count);
    if (workload === 'gallery') await Promise.all(paths.slice(1).map(p => get(server, p, agent, count)));
  }
  try {
    for (let i = 0; i < 4; i++) await load();
    count.requests = count.reused = 0;
    const start = performance.now();
    await Promise.all(Array.from({length: clients}, async () => {
      for (let i = 0; i < samples / clients; i++) {
        const t = performance.now();
        await load();
        times.push(performance.now() - t);
      }
    }));
    const seconds = (performance.now() - start) / 1000;
    times.sort((a,b) => a-b);
    trials.push({server, round, workload, clients, reuse, samples, seconds, ...count,
                 per_second: samples / seconds, p50_ms: quantile(times,.5), p95_ms: quantile(times,.95)});
  } finally { agent.destroy(); }
}

async function browserTrials() {
  const proc = spawn(chrome, ['--headless', '--disable-gpu', '--no-first-run', '--disable-extensions',
    '--disable-background-networking','--no-default-browser-check','--user-data-dir='+profile,
    '--remote-debugging-port=0','about:blank'], {stdio:'ignore'});
  const stopped = once(proc, 'exit');
  let ws;
  try {
    let port;
    for (let i=0;i<100 && !port;i++) {
      await sleep(100);
      try { port=(await readFile(profile+'/DevToolsActivePort','utf8')).split('\n')[0]; } catch {}
    }
    const tabs=await (await fetch('http://127.0.0.1:'+port+'/json/list')).json();
    ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);
    await once(ws, 'open');
    let seq=0;
    const pending=new Map();
    ws.onmessage=event=>{
      const m=JSON.parse(event.data);
      if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    };
    function send(method,params={}) {
      return new Promise((resolve,reject)=>{
        const id=++seq;
        pending.set(id,m=>m.error?reject(Error(m.error.message)):resolve(m.result));
        ws.send(JSON.stringify({id,method,params}));
      });
    }
    await send('Network.enable');
    await send('Network.setCacheDisabled',{cacheDisabled:true});
    const rows=[];
    for(let round=-4;round<40;round++) {
      for(const server of ordered(round)) {
        const url=urls[server]+'/?bench='+round;
        await send('Page.navigate',{url});
        let result;
        for(let poll=0;poll<100 && !result;poll++) {
          const reply=await send('Runtime.evaluate',{returnByValue:true,expression:
            '(() => {const n=performance.getEntriesByType("navigation")[0];'+
            'if(location.href!== '+JSON.stringify(url)+' || !n?.loadEventEnd) return null;'+
            'return {load_ms:n.loadEventEnd, ttfb_ms:n.responseStart-n.requestStart,'+
            'photos:[...document.querySelectorAll(".card img")].filter(i=>i.complete && i.naturalWidth>0).length,'+
            'jpeg_sizes:performance.getEntriesByType("resource").filter(r=>r.name.endsWith(".jpg")).map(r=>r.encodedBodySize)};})()'});
          result=reply.result.value;
          if(!result) await sleep(5);
        }
        assert.equal(result?.photos,4);
        assert.deepEqual(result.jpeg_sizes.sort((a,b)=>a-b), paths.slice(1).map(p=>files[p].bytes).sort((a,b)=>a-b));
        if(round>=0) rows.push({server,round,load_ms:result.load_ms,ttfb_ms:result.ttfb_ms});
      }
    }
    return rows;
  } finally { ws?.close(); proc.kill(); await stopped; }
}

for(const name of names) for(const path of paths) {
  const response=await fetch(urls[name]+path);
  assert.equal(response.status,200);
  assert.equal(createHash('sha256').update(Buffer.from(await response.arrayBuffer())).digest('hex'),files[path].sha256);
}
const browser=await browserTrials();
for(let round=0;round<6;round++) {
  for(const [workload,clients,reuse,samples] of [
    ['gallery',1,true,96],['gallery',4,true,96],['gallery',4,false,96],
    ['html',1,true,320],['html',8,true,320]
  ]) for(const name of ordered(round)) await trial(name,round,workload,clients,reuse,samples);
}
// Two 15-second windows per server. Include dispatch delay in the latency.
const paced = [];
for (let round = 0; round < 2; round++) for (const server of ordered(round)) {
  const agent = new http.Agent({keepAlive:true, maxSockets:16});
  const count = {requests:0, reused:0};
  const latencies = [], active = new Set();
  const start = performance.now();
  try {
    for (let i = 0; i < 375; i++) {
      const due = start + i * 40;
      while (performance.now() < due) await sleep(Math.max(1, due - performance.now()));
      if (active.size >= 4) await Promise.race(active);
      const load = (async () => {
        await get(server, '/', agent, count);
        await Promise.all(paths.slice(1).map(p => get(server,p,agent,count)));
        latencies.push(performance.now() - due);
      })();
      active.add(load);
      load.then(() => active.delete(load), () => {});
    }
    await Promise.all(active);
    assert.equal(latencies.length,375);
    latencies.sort((a,b)=>a-b);
    paced.push({round,server,samples:latencies.length,...count,
                p50_ms:quantile(latencies,.5),p95_ms:quantile(latencies,.95),max_ms:latencies.at(-1)});
  } finally { agent.destroy(); }
}
console.log(JSON.stringify({browser,trials,paced}));
