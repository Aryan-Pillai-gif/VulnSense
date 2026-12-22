const {JSDOM,VirtualConsole}=require("jsdom");const base="http://127.0.0.1:8765/";const errs=[];
const vc=new VirtualConsole();vc.on("jsdomError",e=>errs.push(e.message));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
(async()=>{
 const dom=await JSDOM.fromURL(base,{runScripts:"dangerously",resources:"usable",pretendToBeVisual:true,virtualConsole:vc,beforeParse(w){w.fetch=(u,o)=>fetch(new URL(u,base),o);w.HTMLDialogElement.prototype.showModal=function(){};w.confirm=()=>true}});
 const w=dom.window,d=w.document;await sleep(1200);
 w.location.hash="Projects";await sleep(1200);
 const f=d.querySelector("#pf").elements;f.name.value="UI flow test";f.target.value="http://127.0.0.1:8765";f.auth.checked=true;
 d.querySelector("#pf").dispatchEvent(new w.Event("submit",{cancelable:true}));await sleep(1500);
 console.log("after create ->",w.location.hash,"|",d.querySelector("#v").textContent.replace(/\s+/g," ").slice(0,160));
 w.location.hash="NewScan";await sleep(1500);
 console.log("profiles shown:",[...d.querySelectorAll(".pc h4")].map(x=>x.textContent).join(", "));
 const nf=d.querySelector("#nf");nf.elements.auth.checked=true;nf.dispatchEvent(new w.Event("submit",{cancelable:true}));await sleep(1500);
 console.log("after start ->",w.location.hash);
 for(let i=0;i<30;i++){await sleep(1000);if(/complete|failed/.test(d.querySelector("#v").textContent.slice(0,200)))break}
 const t=d.querySelector("#v").textContent.replace(/\s+/g," ");
 console.log("scan page:",t.slice(0,330));
 console.log("pdf link:",!!d.querySelector('a[href$="report.pdf"]'),"| finding rows:",d.querySelectorAll("#ft tr.k").length);
 console.log("errors:",errs.length?errs:"none");process.exit(0)})();
