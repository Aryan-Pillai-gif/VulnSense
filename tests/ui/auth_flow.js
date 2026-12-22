// jsdom UI test for manual authorization. Run: python tests/ui/serve_for_ui.py 8766  (in another terminal), then: node tests/ui/auth_flow.js
const {JSDOM,VirtualConsole}=require("jsdom");const base="http://127.0.0.1:"+(process.env.PORT||8766)+"/";const errs=[],fails=[];
const vc=new VirtualConsole();vc.on("jsdomError",e=>errs.push(e.message));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));const ok=(c,m)=>{console.log((c?"PASS ":"FAIL ")+m);if(!c)fails.push(m)};
(async()=>{
 const dom=await JSDOM.fromURL(base,{runScripts:"dangerously",resources:"usable",pretendToBeVisual:true,virtualConsole:vc,beforeParse(w){w.fetch=(u,o)=>fetch(new URL(u,base),o);w.HTMLDialogElement.prototype.showModal=function(){};w.confirm=()=>true;w.prompt=()=>"contract ended"}});
 const w=dom.window,d=w.document,txt=()=>d.querySelector("#v").textContent.replace(/\s+/g," ");await sleep(1200);
 ok([...d.querySelectorAll("nav a")].map(a=>a.textContent.trim()).includes("Authorizations"),"nav has Authorizations");
 w.location.hash="Projects";await sleep(1200);
 const f=d.querySelector("#pf"),E=f.elements;
 ok(d.querySelector("#mf").style.display=="none","manual fields hidden by default (DNS/HTTP is default)");
 E.am.value="manual";E.am.dispatchEvent(new w.Event("change"));ok(d.querySelector("#mf").style.display=="block","manual fields shown when selected");
 E.name.value="Acme shop";E.target.value="https://shop.acme-example.com";E.auth.checked=true;E.ap.value="Jane Doe";E.ao.value="Acme Ltd";E.ae.value="jane@acme-example.com";
 f.dispatchEvent(new w.Event("submit",{cancelable:true}));await sleep(1500);
 ok(!/#Project\/\d+/.test(w.location.hash)&&/explicit permission/i.test(d.querySelector("#toast").textContent),"missing confirmation is rejected by the server and no project is created");
 E.ac.checked=true;f.dispatchEvent(new w.Event("submit",{cancelable:true}));await sleep(1500);
 ok(/#Project\/\d+/.test(w.location.hash),"project created -> "+w.location.hash);
 ok(/Authorization/.test(txt())&&/Active/.test(txt())&&/Jane Doe/.test(txt())&&/Acme Ltd/.test(txt())&&/shop\.acme-example\.com only/.test(txt()),"project page shows active manual authorization, person, org, scope");
 ok(/manual authorization #\d+ until/.test(txt()),"project page shows basis");
 w.location.hash="NewScan";await sleep(1500);
 const btn=d.querySelector("#nf button.pri");ok(btn&&!btn.disabled&&/manual/.test(txt()),"New Scan enabled for manually authorized target");
 d.querySelector("#nf").elements.auth.checked=true;d.querySelector("#nf").dispatchEvent(new w.Event("submit",{cancelable:true}));await sleep(1500);
 ok(/not reachable/i.test(d.querySelector("#toast").textContent),"scan passes the authorization gate (then stops: host unreachable by design in this test) -> "+d.querySelector("#toast").textContent.slice(0,60));
 w.location.hash="Authorizations";await sleep(1500);
 ok(/Manual authorizations/.test(txt())&&/Authorization history/.test(txt())&&/Authorization created/.test(txt())&&/Active/.test(txt()),"Authorizations page shows list + history");
 const rb=[...d.querySelectorAll("button.dng")].find(b=>/Revoke/.test(b.textContent));ok(!!rb,"Revoke button present");rb.click();await sleep(1500);
 ok(/Revoked/.test(txt())&&/contract ended/.test(txt())&&/Authorization revoked/.test(txt()),"revoked status, reason and history shown");
 ok(![...d.querySelectorAll("button.dng")].some(b=>/Revoke/.test(b.textContent)),"no revoke button after revocation");
 w.location.hash="NewScan";await sleep(1500);
 ok(d.querySelector("#nf button.pri").disabled&&/not authorized/i.test(txt()),"New Scan disabled after revocation");
 // XSS: hostile text must be inert
 w.location.hash="Projects";await sleep(1000);
 const r=await fetch(base+"api/projects",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name:"<img src=x onerror=alert(1)>",kind:"web",target:"https://xss.acme-example.org",authorized:true,auth_method:"manual",manual:{person_name:"Eve Mallory",organization:"Eve & Co",contact_email:"eve@acme-example.org",permission_confirmed:true,expires_at:new Date(Date.now()+864e5*5).toISOString().slice(0,10)}})});
 ok(r.status==200,"hostile project name and org accepted as data ("+r.status+")");
 w.location.hash="Authorizations";await sleep(1500);
 ok(d.querySelectorAll("#v img, #v script").length==0&&txt().includes("<img src=x onerror=alert(1)>"),"hostile markup rendered as text, not elements");
 console.log("JS errors:",errs.length?errs:"none");ok(errs.length==0,"no JavaScript errors");
 console.log(fails.length?`\n${fails.length} FAILED`:"\nALL UI CHECKS PASSED");process.exit(fails.length?1:0)})();
