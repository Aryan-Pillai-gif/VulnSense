const {JSDOM,VirtualConsole}=require("jsdom");
const base="http://127.0.0.1:8765/";const errs=[];
const vc=new VirtualConsole();vc.on("jsdomError",e=>errs.push("jsdomError: "+e.message));vc.on("error",e=>errs.push("console.error: "+e));
(async()=>{
 const dom=await JSDOM.fromURL(base,{runScripts:"dangerously",resources:"usable",pretendToBeVisual:true,virtualConsole:vc,beforeParse(w){
  w.fetch=(u,o)=>fetch(new URL(u,base),o);w.HTMLDialogElement.prototype.showModal=function(){this.open=true};w.HTMLDialogElement.prototype.close=function(){this.open=false};w.confirm=()=>true;}});
 const w=dom.window;await new Promise(r=>setTimeout(r,1500));
 const routes=["Dashboard","Projects","Project/1","NewScan","Scans","Scan/1","Findings","Assistant","Reports","Settings"];
 for(const r of routes){w.location.hash=r;await new Promise(r=>setTimeout(r,1200));
  const t=w.document.querySelector("#v").textContent.replace(/\s+/g," ");const bad=/undefined|\[object|NaN/.test(t);
  console.log((bad?"WARN ":"ok   ")+r.padEnd(10),t.slice(0,110));}
 // open a finding dialog, check XSS-safe rendering
 w.location.hash="Scan/1";await new Promise(r=>setTimeout(r,1500));
 await w.openFinding(1);await new Promise(r=>setTimeout(r,800));
 console.log("dialog:",w.document.querySelector("#dlg").textContent.replace(/\s+/g," ").slice(0,200));
 console.log("injected <script>/<img> elements in DOM:",w.document.querySelectorAll("#v script, #dlg script, #v img, #dlg img").length);
 console.log("errors:",errs.length?errs:"none");process.exit(0)})();
