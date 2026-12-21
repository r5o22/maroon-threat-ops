/* ---------- team-added tools via local API (self-hosted) ---------- */
const CAT_KEYS=Object.keys(CATS);
const CLS_OK=["TP","FP","NV","INFO"];
const SEV_OK=["C","H","M","L"];
function sanitizeTool(raw,id,author){
  raw=(raw&&typeof raw==="object")?raw:{};
  const cat=CAT_KEYS.includes(raw.cat)?raw.cat:"osint";
  const links=Array.isArray(raw.links)?raw.links.filter(l=>Array.isArray(l)&&l.length>=2).map(l=>[String(l[0]),String(l[1])]):[];
  const findings=Array.isArray(raw.findings)?raw.findings.map(r=>Array.isArray(r)?[String(r[0]||""),CLS_OK.includes(r[1])?r[1]:"NV",String(r[2]||""),String(r[3]||"")]:["","NV","",""]):[];
  const ex=(raw.ex&&typeof raw.ex==="object")?raw.ex:{};
  const sid=String(id);
  return {
    id:"c_"+sid,cat,_community:true,_docId:sid,_toolId:sid,_author:author||raw.author||"",status:null,aiDrafted:!!raw.aiDrafted,_overrideOf:String(raw.overrideOf||""),
    name:String(raw.name||"Untitled"),sub:String(raw.sub||"Team addition"),
    tag:String(raw.tag||""),what:String(raw.what||""),
    links:links.length?links:[["info","—"]],
    install:String(raw.install||""),usage:String(raw.usage||""),
    check:Array.isArray(raw.check)?raw.check.map(String):[],
    findings:findings.length?findings:[["(not classified)","NV","Contributor did not classify","Validate before reporting"]],
    validate:String(raw.validate||""),
    refs:normRefs(raw.refs),
    flow:normFlow(raw.flow),
    ex:{t:String(ex.t||raw.name||""),a:String(ex.a||"—"),e:String(ex.e||"—"),i:String(ex.i||"—"),s:SEV_OK.includes(ex.s)?ex.s:"M",r:String(ex.r||"—")}
  };
}
function normRefs(rf){
  rf=(rf&&typeof rf==="object")?rf:{};
  const out={
    read:Array.isArray(rf.read)?rf.read.filter(function(x){return Array.isArray(x)&&x.length>=1;}).map(function(x){return [String(x[0]||""),String(x[1]||"")];}):[],
    cwe:Array.isArray(rf.cwe)?rf.cwe.map(String):[],
    cve:Array.isArray(rf.cve)?rf.cve.map(String):[]
  };
  if(Array.isArray(rf.doc)&&rf.doc.length>=2&&String(rf.doc[1]||"").indexOf("http")===0)out.doc=[String(rf.doc[0]||"Official docs"),String(rf.doc[1]||"")];
  return out;
}
function normFlow(fl){
  if(!Array.isArray(fl))return [];
  const K={seed:1,src:1,proc:1,filter:1,out:1};
  return fl.slice(0,6).map(function(st){
    st=(st&&typeof st==="object")?st:{};
    const k=K[st.k]?st.k:"proc";
    if(Array.isArray(st.g))return {k:k,g:st.g.slice(0,5).map(String)};
    return {k:k,n:String(st.n||"")};
  }).filter(function(st){return st.g?st.g.length:st.n;});
}
function parseFlow(str){
  const stages=String(str||"").split(">").map(function(s){return s.trim();}).filter(Boolean);
  return stages.map(function(st,i){
    const parts=st.split(",").map(function(x){return x.trim();}).filter(Boolean);
    const last=i===stages.length-1;
    if(parts.length>1)return {k:i===0?"seed":"src",g:parts.slice(0,4)};
    return {k:i===0?"seed":(last?"out":"proc"),n:parts[0]};
  });
}

/* Removals are confirmed by entering the server admin token at delete time (no persistent admin mode). */
window.__isOwner=true;
addBtn.hidden=false;

async function loadCommunity(){
  try{
    const r=await fetch("api/tools",{cache:"no-store"});
    if(!r.ok)throw 0;
    const rows=await r.json();
    const list=(Array.isArray(rows)?rows:[]).map(function(row){try{return sanitizeTool(row,row.id,row.author);}catch(_){return null;}}).filter(Boolean);
    list.sort(function(a,b){return a.name.localeCompare(b.name);});
    community=list;dbState.textContent="";renderAll();
  }catch(_){dbState.textContent="Can't reach the toolkit server (is app.py running?).";}
}
loadCommunity();
setInterval(loadCommunity,20000);

async function onDelete(btn){
  const isRevert=(btn.textContent||"").trim()==="revert";
  const tok=prompt("Enter the server admin token to "+(isRevert?"revert this tool to the original":"remove this tool")+":");
  if(tok===null)return;
  if(!tok.trim()){alert("A token is required to "+(isRevert?"revert":"remove")+" a tool.");return;}
  const old=btn.textContent;btn.textContent=isRevert?"reverting…":"removing…";
  try{
    const r=await fetch("api/tools/"+encodeURIComponent(btn.dataset.doc),{method:"DELETE",headers:{"X-Admin-Token":tok.trim()}});
    if(r.status===403){btn.textContent=old;alert("Token rejected.\n\nThe token you entered does not match the server's MTO_ADMIN_TOKEN — or removals aren't enabled because MTO_ADMIN_TOKEN is blank on the server.\n\nSet MTO_ADMIN_TOKEN in docker-compose.yml, run 'docker compose up --build', and use that exact value.");return;}
    if(!r.ok)throw 0;
    await loadCommunity();
  }catch(_){btn.textContent=old;alert("Couldn't remove the tool — is the server running?");}
}

/* ---------- Add / edit tool form ---------- */
let qaAiDrafted=false;
let editState={mode:"new",recordId:"",overrideOf:""};
let aiAvailable=null;
fetch("api/ai-status").then(function(r){return r.json();}).then(function(d){aiAvailable=!!(d&&d.available);}).catch(function(){aiAvailable=false;});
const QA_FIELDS=["f_name","f_author","f_sub","f_tag","f_what","f_flow","f_repo","f_site","f_install","f_usage","f_check","f_find","f_validate","f_doc","f_read","f_cwe","f_cve","f_ex_t","f_ex_a","f_ex_e","f_ex_i","f_ex_r"];
const QA_NOTE_DEFAULT="Download the repo (GitHub ▸ Code ▸ Download ZIP) and pick it here. Install, usage and language come from the README; the security sections are drafted for you to review. Nothing runs — files are only read (5 MB max).";
function resetAddForm(){
  QA_FIELDS.forEach(function(i){const el=document.getElementById(i);if(el)el.value="";});
  const sev=document.getElementById("f_ex_s");if(sev)sev.value="M";
  const rev=document.getElementById("qa_review");if(rev)rev.style.display="none";
  const ban=document.getElementById("qa_banner");if(ban){ban.style.display="none";ban.className="qa-banner";}
  const fn=document.getElementById("qa_fname");if(fn)fn.textContent="";
  const zip=document.getElementById("qa_zip");if(zip)zip.value="";
  const note=document.getElementById("qa_note");if(note)note.textContent=QA_NOTE_DEFAULT;
  const fm=document.getElementById("formMsg");if(fm)fm.textContent="";
  const prim=document.getElementById("qa_primary");if(prim)prim.style.display="";
  const title=document.querySelector("#modal h3");if(title)title.textContent="Add a tool";
  const saveb=document.getElementById("saveTool");if(saveb)saveb.textContent="Add tool";
  qaAiDrafted=false;editState={mode:"new",recordId:"",overrideOf:""};
}

/* ---------- Edit an existing tool (team-added, or a built-in via an overlay) ---------- */
function flowToStr(fl){if(!Array.isArray(fl))return "";return fl.map(function(s){return s.g?s.g.join(", "):(s.n||"");}).filter(Boolean).join(" > ");}
function setVal(id,val){const el=document.getElementById(id);if(el)el.value=(val==null?"":String(val));}
function onEditTool(id){
  const list=(typeof allTools==="function"?allTools():[]);
  const t=list.filter(function(x){return x.id===id;})[0];if(!t)return;
  resetAddForm();
  const isComm=!!t._community;
  const refs=isComm?(t.refs||{}):((typeof REFS!=="undefined"&&REFS[t.id])||{});
  const flow=isComm?(t.flow||[]):((typeof FLOWS!=="undefined"&&FLOWS[t.id])||[]);
  setVal("f_cat",t.cat);setVal("f_ofmt",t.ofmt||"");setVal("f_name",t.name);setVal("f_sub",t.sub);setVal("f_tag",t.tag);setVal("f_what",t.what);
  setVal("f_flow",flowToStr(flow));
  let repo="",site="";(t.links||[]).forEach(function(l){const lab=String(l[0]||"").toLowerCase(),val=String(l[1]||"");if(/^https?:/.test(val)){if(/git/.test(lab)&&!repo)repo=val;else if(!site)site=val;}});
  setVal("f_repo",repo);setVal("f_site",site);
  setVal("f_install",t.install);setVal("f_usage",t.usage);
  setVal("f_check",(t.check||[]).join("\n"));
  setVal("f_find",(t.findings||[]).map(function(r){return (Array.isArray(r)?r:[]).join(" | ");}).join("\n"));
  setVal("f_validate",t.validate);
  const ex=t.ex||{};setVal("f_ex_t",ex.t);setVal("f_ex_a",ex.a);setVal("f_ex_e",ex.e);setVal("f_ex_i",ex.i);setVal("f_ex_r",ex.r);
  const sv=document.getElementById("f_ex_s");if(sv)sv.value=(["C","H","M","L"].indexOf(ex.s)>=0?ex.s:"M");
  setVal("f_read",(refs.read||[]).map(function(r){return Array.isArray(r)?(r[0]+" | "+(r[1]||"")):r;}).join("\n"));
  setVal("f_cwe",(refs.cwe||[]).join(", "));
  setVal("f_cve",(refs.cve||[]).join(", "));
  setVal("f_doc",(refs.doc&&refs.doc[1])?refs.doc[1]:"");
  setVal("f_author",t._author||"");
  qaAiDrafted=!!t.aiDrafted;
  if(t._editedBuiltin)editState={mode:"edit",recordId:t._docId,overrideOf:t.id};
  else if(t._community)editState={mode:"edit",recordId:t._docId,overrideOf:""};
  else editState={mode:"edit",recordId:"",overrideOf:t.id};
  const prim=document.getElementById("qa_primary");if(prim)prim.style.display="none";
  const title=document.querySelector("#modal h3");if(title)title.textContent="Edit "+(t.name||"tool");
  const saveb=document.getElementById("saveTool");if(saveb)saveb.textContent="Save changes";
  const b=document.getElementById("qa_banner");
  b.className="qa-banner";b.style.display="block";
  b.innerHTML=t._community?(t._editedBuiltin?"Editing your team's changes to a built-in tool. Save to update the overlay (an admin can remove it to revert to the original).":"Editing a team-added tool — changes update it for everyone."):"Editing a built-in tool. Your changes are saved as an <b>overlay</b> on top of the original; the core 46 stay in the code, and an admin can revert by removing the overlay.";
  document.getElementById("qa_review").style.display="block";
  modal.classList.add("show");
  document.getElementById("qa_review").scrollIntoView({block:"start"});
}
window.onEditTool=onEditTool;
addBtn.addEventListener("click",function(){resetAddForm();modal.classList.add("show");});
modal.addEventListener("click",function(e){if(e.target===modal||e.target.closest("[data-close]"))modal.classList.remove("show");});
function v(id){const el=document.getElementById(id);return el?el.value.trim():"";}
function vlines(id){return v(id).split("\n").map(function(s){return s.trim();}).filter(Boolean);}

document.getElementById("saveTool").addEventListener("click",async function(){
  const msg=document.getElementById("formMsg");
  const name=v("f_name");if(!name){msg.textContent="Tool name is required.";return;}
  const tag=v("f_tag"),what=v("f_what");
  if(!tag||!what){msg.textContent="Tagline and 'what it does' are required.";return;}
  const findings=vlines("f_find").map(function(l){const p=l.split("|").map(function(x){return x.trim();});return [p[0]||"",p[1]||"NV",p[2]||"",p[3]||""];});
  const links=[];const repo=v("f_repo"),site=v("f_site");
  if(repo)links.push(["GitHub",repo]);if(site)links.push(["Site",site]);
  const rRead=vlines("f_read").map(function(l){const p=l.split("|").map(function(x){return x.trim();});return [p[0]||p[1]||"",p[1]||""];});
  const rCwe=v("f_cwe").split(/[,\n]/).map(function(x){return x.trim();}).filter(Boolean);
  const rCve=v("f_cve").split(/[,\n]/).map(function(x){return x.trim();}).filter(Boolean);
  const rDocU=v("f_doc").trim();
  const refs={read:rRead,cwe:rCwe,cve:rCve};
  if(rDocU&&rDocU.indexOf("http")===0)refs.doc=["Official docs",rDocU];
  const flow=parseFlow(v("f_flow"));
  const tool={name:name,cat:v("f_cat")||"osint",sub:v("f_sub")||"Team addition",tag:tag,what:what,links:links,ofmt:v("f_ofmt")||"",
    install:v("f_install"),usage:v("f_usage"),check:vlines("f_check"),findings:findings,validate:v("f_validate"),
    author:v("f_author")||"Team member",refs:refs,flow:flow,aiDrafted:qaAiDrafted,
    ex:{t:v("f_ex_t")||name,a:v("f_ex_a"),e:v("f_ex_e"),i:v("f_ex_i"),s:v("f_ex_s")||"M",r:v("f_ex_r")}};
  let method="POST",ep="api/tools";
  if(editState.mode==="edit"){
    if(editState.overrideOf)tool.overrideOf=editState.overrideOf;
    if(editState.recordId){method="PUT";ep="api/tools/"+encodeURIComponent(editState.recordId);}
  }
  msg.textContent="Saving…";
  try{
    const r=await fetch(ep,{method:method,headers:{"Content-Type":"application/json"},body:JSON.stringify(tool)});
    if(!r.ok)throw 0;
    msg.textContent=editState.mode==="edit"?"Saved ✓":"Added ✓";
    await loadCommunity();
    setTimeout(function(){modal.classList.remove("show");resetAddForm();},700);
  }catch(_){msg.textContent="Couldn't save — is the server running?";}
});

/* ---------- Auto-fill: ZIP facts + AI-drafted security sections (reviewed before save) ---------- */
(function(){
  const go=document.getElementById("qa_go");if(!go)return;
  const note=document.getElementById("qa_note");const fileEl=document.getElementById("qa_zip");const fnameEl=document.getElementById("qa_fname");
  function setv(id,val){const el=document.getElementById(id);if(el&&val)el.value=val;}
  function urlName(url){if(!url)return "";const m=url.replace(/\/+$/,"").match(/([^\/]+?)(?:\.git)?$/);return m?m[1]:"";}
  function reveal(bannerHtml,isAi){
    const rev=document.getElementById("qa_review");rev.style.display="block";
    const b=document.getElementById("qa_banner");
    if(bannerHtml){b.innerHTML=bannerHtml;b.style.display="block";b.className="qa-banner"+(isAi?" ai":"");}else{b.style.display="none";}
    rev.scrollIntoView({behavior:"smooth",block:"nearest"});
  }
  if(fileEl)fileEl.addEventListener("change",function(){const f=fileEl.files&&fileEl.files[0];if(fnameEl)fnameEl.textContent=f?f.name:"";});
  const manual=document.getElementById("qa_manual");
  if(manual)manual.addEventListener("click",function(){qaAiDrafted=false;if(!v("f_name"))setv("f_name",urlName(v("f_repo")));reveal("Fill in the tool's details below.",false);});
  go.addEventListener("click",async function(){
    const what=v("f_what");const f=fileEl&&fileEl.files&&fileEl.files[0];const url=v("f_repo");
    if(!what){note.textContent="Add a short 'What it does' first — the draft is built from it.";return;}
    if(!f&&!url){note.textContent="Add a repo ZIP (recommended) or at least the Repo / URL.";return;}
    if(f&&f.size>5*1024*1024){note.textContent="That ZIP is over 5 MB.";return;}
    if(location.protocol==="file:"){note.innerHTML="Open the app <b>through the server</b> (<code>docker compose up</code> or <code>python3 app.py</code>), not as a file — auto-fill needs the backend.";return;}
    let facts={},readme="";
    if(f){
      note.textContent="Reading the repo…";
      try{
        const r=await fetch("api/analyze-zip",{method:"POST",headers:{"Content-Type":"application/zip"},body:f});
        if(r.status===404){note.innerHTML="This server is an older build without the analyzer. Update <b>app.py</b> and run <b>docker compose up --build</b>, then try again.";return;}
        const d=await r.json();
        if(!r.ok){note.textContent="Couldn't read the ZIP: "+((d&&d.error)||"error");return;}
        facts=d;readme=d.readme||"";
      }catch(_){note.textContent="Couldn't reach the server to analyze the ZIP.";return;}
    }
    const nm=facts.name||urlName(url);
    setv("f_name",nm);if(facts.sub)setv("f_sub",facts.sub);
    let install=facts.install||"";
    if(url){let clone=url.replace(/\/$/,"");if(!/\.git$/.test(clone))clone+=".git";install="git clone "+clone+(install?"\n"+install:"");}
    if(install)setv("f_install",install);
    if(facts.usage)setv("f_usage",facts.usage);
    note.textContent="Drafting the security sections…";qaAiDrafted=false;
    let banner="",isAi=false;
    try{
      const ar=await fetch("api/ai-draft",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name:nm,what:what,cat:v("f_cat"),repoUrl:url,lang:facts.lang||"",readme:readme})});
      const ad=await ar.json();
      if(ad&&ad.available&&ad.draft){
        const d=ad.draft;qaAiDrafted=true;isAi=true;
        if(d.tag)setv("f_tag",d.tag);
        if(d.flow)setv("f_flow",d.flow);
        if(d.cwe&&d.cwe.length){const el=document.getElementById("f_cwe");if(el)el.value=d.cwe.join(", ");}
        if(d.check&&d.check.length){const el=document.getElementById("f_check");if(el)el.value=d.check.join("\n");}
        if(d.findings&&d.findings.length){const el=document.getElementById("f_find");if(el)el.value=d.findings.map(function(r){return r.join(" | ");}).join("\n");}
        if(d.validate)setv("f_validate",d.validate);
        if(d.example){const e=d.example;setv("f_ex_t",e.t);setv("f_ex_a",e.a);setv("f_ex_e",e.e);setv("f_ex_i",e.i);setv("f_ex_r",e.r);const s=document.getElementById("f_ex_s");if(s&&e.s)s.value=e.s;}
        banner="<b>⚠ AI-drafted security sections — not verified.</b> Read every line and correct the classifications, validation and example before saving. Install and usage came from the README, not the AI.";
      }else if(ad&&ad.available===false){
        banner="Facts filled from the repo. <b>AI drafting isn't set up on this server</b> — complete the security sections (what to check, finding classification, manual validation) yourself.";
      }else{
        banner="Facts filled from the repo. The AI draft didn't come through"+((ad&&ad.error)?(" ("+ad.error+")"):"")+", so complete the security sections yourself.";
      }
    }catch(_){banner="Facts filled from the repo. Couldn't reach the AI drafter — complete the security sections yourself.";}
    if(!v("f_tag"))setv("f_tag",what.split(/[.!?]/)[0].slice(0,90));
    note.textContent="";
    reveal(banner,isAi);
  });
})();

/* ---------- Engagement Workspace (saved engagements, plan, findings) ---------- */
(function(){
  function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c];});}
  const STATUSES=["scoping","testing","reporting","done"];
  const PSTATE=["todo","doing","done","skip"];
  const SEVS=["C","H","M","L","INFO"];
  const VDS=["TP","FP","NV"];
  const RV_LABEL={draft:"Draft","needs-review":"Needs review",approved:"Approved",returned:"Returned"};
  const RV_OPTS=["draft","needs-review","approved","returned"];
  function mtoMode(){try{return localStorage.getItem('mto_mode')==='standard'?'standard':'guided';}catch(_){return 'guided';}}
  function mtoSetMode(m){try{localStorage.setItem('mto_mode',m);}catch(_){}}
  var wsFindFilter='all';
  const MTO_GLOSSARY=[
    ["ROE (Rules of Engagement)","The signed document defining what you may test, when, how, and what is off-limits. Testing outside it is unauthorized — missing information is never permission."],
    ["Scope","The exact set of assets you are authorized to test. In-scope = explicitly listed; everything else is off-limits, however interesting."],
    ["Attack surface","Everything an attacker could interact with — hosts, ports, endpoints, parameters. Mapping it is reconnaissance; the surface itself is not a finding."],
    ["TP / FP / NV","True Positive (confirmed real), False Positive (not real / not exploitable here), Not Validated (a lead you have not yet confirmed). You make the call, not the scanner."],
    ["Severity","How serious a finding is (Critical / High / Medium / Low / Info), driven by real impact and exploitability — set it by evidence, not by a scanner's label."],
    ["CVSS","Common Vulnerability Scoring System — a 0–10 score derived from exploitability and impact metrics; a common way to justify a severity rating."],
    ["CWE","Common Weakness Enumeration — a catalog of weakness types (e.g. CWE-79 = Cross-Site Scripting) used to classify a finding's root cause."],
    ["CVE","Common Vulnerabilities and Exposures — a unique ID for one specific, publicly known vulnerability in a product."],
    ["OWASP Top 10","The ten most critical web-application security risks, published by OWASP — a common baseline for web-app test coverage."],
    ["Kill chain","The stages of an intrusion (recon → weaponize → deliver → exploit → install → command-and-control → actions). Helps frame where a finding sits in an attack."],
    ["False positive","A result that looks like a vulnerability but is not exploitable here — version banners, soft-404s and gated (401/403) endpoints are common causes."],
    ["Black / Grey / White box","How much you are told up front: nothing (black), partial (grey), or full access and source (white)."]
  ];
  function openGlossary(){
    var ov=document.getElementById('mto_gloss');
    if(!ov){ov=document.createElement('div');ov.id='mto_gloss';document.body.appendChild(ov);}
    ov.innerHTML='<div class="gl-wrap"><div class="gl-bar"><b>VAPT concepts</b><button class="ws-back" id="gl_close" style="margin-left:auto">Close</button></div><div class="gl-body">'
      +MTO_GLOSSARY.map(function(t){return '<div class="gl-item"><div class="gl-t">'+esc(t[0])+'</div><div class="gl-d">'+esc(t[1])+'</div></div>';}).join('')+'</div></div>';
    ov.style.display='block';
    ov.querySelector('#gl_close').onclick=function(){ov.style.display='none';};
  }
  let wsCurrent=null, wsEng=null, wsList=[], wsAddingFinding=false, wsEditFid="";
  function bodyEl(){return document.getElementById("ws_body");}

  async function apiGet(path){const r=await fetch("api/"+path,{cache:"no-store"});if(!r.ok)throw new Error("http "+r.status);return r.json();}
  async function apiSend(path,method,obj){return fetch("api/"+path,{method:method,headers:{"Content-Type":"application/json"},body:obj?JSON.stringify(obj):undefined});}

  async function wsRender(){
    const el=bodyEl();if(!el)return;
    if(wsCurrent)return renderDetail();
    el.innerHTML='<div class="ws-empty">Loading…</div>';
    try{wsList=await apiGet("engagements");}
    catch(_){el.innerHTML='<div class="ws-empty">Can\'t reach the server — is app.py running?</div>';return;}
    renderList();
  }
  window.wsRender=wsRender;

  function renderList(){
    let h='<div class="ws-bar ws-new">'
      +'<input id="ws_name" placeholder="New engagement name" style="min-width:220px">'
      +'<input id="ws_client" placeholder="Client (optional)">'
      +'<button class="ws-add-btn" id="ws_create">Create engagement</button></div>';
    if(!wsList.length)h+='<div class="ws-empty">No engagements yet. Create one above — or scope one in the Engagement Scoper and save it here.</div>';
    else wsList.forEach(function(e){
      const st=e.status||"scoping",fc=e.findingsCount||0;
      h+='<div class="ws-eng" data-open="'+esc(e.id)+'"><span class="eid">'+esc(e.id)+'</span>'
        +'<span><span class="enm">'+esc(e.name)+'</span>'+(e.client?' <span class="ecl">· '+esc(e.client)+'</span>':'')+'</span>'
        +'<span class="espacer"></span><span class="ws-fcount">'+fc+' finding'+(fc===1?'':'s')+'</span>'
        +'<span class="st-badge st-'+esc(st)+'">'+esc(st)+'</span></div>';
    });
    bodyEl().innerHTML=h;
  }

  async function openEng(id){wsCurrent=id;wsAddingFinding=false;wsEditFid="";await renderDetail();}

  function scopeVal(v){
    if(Array.isArray(v))return v.join(", ");
    if(v&&typeof v==="object")return Object.keys(v).map(function(k){return k+": "+v[k];}).join("; ");
    return String(v==null?"":v);
  }
  function findById(fid){return ((wsEng&&wsEng.findings)||[]).filter(function(x){return x.id===fid;})[0]||null;}
  const ATT_OK={"image/png":1,"image/jpeg":1,"image/gif":1,"image/webp":1,"application/pdf":1,"text/plain":1};
  const ATT_MAX=6*1024*1024;
  function readDataURL(file){return new Promise(function(res,rej){const r=new FileReader();r.onload=function(){res(r.result);};r.onerror=function(){rej(r.error);};r.readAsDataURL(file);});}
  async function wsUploadFiles(fid,files){
    let uploaded=0;
    for(let i=0;i<files.length;i++){
      const file=files[i];
      if(!ATT_OK[file.type]){alert('"'+file.name+'": unsupported type. Use PNG, JPG, GIF, WebP, PDF or TXT.');continue;}
      if(file.size>ATT_MAX){alert('"'+file.name+'" is larger than 6 MB.');continue;}
      try{
        const durl=await readDataURL(file);
        const r=await apiSend("findings/"+encodeURIComponent(fid)+"/attachments","POST",{filename:file.name,mime:file.type,data:durl});
        if(r.ok)uploaded++;
        else{let m="upload failed";try{m=(await r.json()).error||m;}catch(_){}alert('"'+file.name+'": '+m);}
      }catch(_){alert('"'+file.name+'": could not read file.');}
    }
    if(uploaded)renderDetail();
  }

  function isImg(m){return /^image\//.test(m||"");}
  function attStrip(f){
    const as=f.attachments||[];
    let h='<div class="fdatt">';
    as.forEach(function(a){
      const u='api/attachments/'+encodeURIComponent(a.id);
      if(isImg(a.mime)){
        h+='<span class="attchip attimg"><a href="'+u+'" target="_blank" rel="noopener" title="'+esc(a.filename)+'"><img src="'+u+'" alt="'+esc(a.filename)+'" loading="lazy"></a><button class="adel" data-adel="'+esc(a.id)+'" title="remove">\u00d7</button></span>';
      }else{
        h+='<span class="attchip attfile"><a href="'+u+'" target="_blank" rel="noopener">\ud83d\udcce '+esc(a.filename)+'</a><button class="adel" data-adel="'+esc(a.id)+'" title="remove">\u00d7</button></span>';
      }
    });
    h+='<label class="attadd" title="Attach screenshot or file (max 6 MB)">+ evidence<input type="file" data-aadd="'+esc(f.id)+'" accept="image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain" multiple hidden></label>';
    return h+'</div>';
  }
  function reviewStrip(f){
    var rs=f.reviewStatus||"draft";
    var h='<div class="fdreview"><span class="rv-badge rv-'+esc(rs)+'">'+esc(RV_LABEL[rs]||rs)+'</span>';
    if(f.reviewComment)h+='<span class="rv-cmt">"'+esc(f.reviewComment)+'"'+(f.reviewedBy?' \u2014 '+esc(f.reviewedBy):'')+'</span>';
    h+='<select class="rv-sel" data-rvstat="'+esc(f.id)+'">'+RV_OPTS.map(function(s){return '<option value="'+s+'"'+(s===rs?' selected':'')+'>'+esc(RV_LABEL[s])+'</option>';}).join('')+'</select>'
      +'<input class="rv-in" data-rvcmt="'+esc(f.id)+'" value="'+esc(f.reviewComment||"")+'" placeholder="reviewer comment…">'
      +'<button class="rv-save" data-rvsave="'+esc(f.id)+'">save review</button>';
    return h+'</div>';
  }
  function findingCard(f){
    const sev=f.severity||"M",vd=f.verdict||"NV",rs=f.reviewStatus||"draft";
    return '<div class="ws-fd sev-'+esc(sev)+'"><div class="fdt">'+esc(f.title)+'</div>'
      +'<div class="fdmeta"><span class="fpill">sev '+esc(sev)+'</span><span class="fpill">'+esc(vd)+'</span>'
      +'<span class="rv-badge rv-'+esc(rs)+'">'+esc(RV_LABEL[rs]||rs)+'</span>'
      +(f.source?'<span class="fpill">'+esc(f.source)+'</span>':'')+(f.affected?'<span class="fpill">'+esc(f.affected)+'</span>':'')
      +(f.phase?'<span class="fpill">'+esc(f.phase)+'</span>':'')+'</div>'
      +(f.evidence?'<div class="fdbody"><code>'+esc(f.evidence)+'</code></div>':'')
      +(f.notes?'<div class="fdbody">'+esc(f.notes)+'</div>':'')
      +attStrip(f)
      +reviewStrip(f)
      +'<div class="fdact"><button data-fedit="'+esc(f.id)+'">edit</button><button data-fdel="'+esc(f.id)+'">delete</button></div></div>';
  }
  function findingForm(f){
    f=f||{};
    return '<div class="ws-ff">'
      +'<div class="full"><label>Title *</label><input id="wf_title" value="'+esc(f.title||"")+'"></div>'
      +'<div><label>Source tool</label><input id="wf_source" value="'+esc(f.source||"")+'"></div>'
      +'<div><label>Affected asset</label><input id="wf_affected" value="'+esc(f.affected||"")+'"></div>'
      +'<div><label>Severity</label><select id="wf_sev">'+SEVS.map(function(s){return '<option'+(s===(f.severity||"M")?' selected':'')+'>'+s+'</option>';}).join('')+'</select></div>'
      +'<div><label>Verdict</label><select id="wf_vd">'+VDS.map(function(s){return '<option'+(s===(f.verdict||"NV")?' selected':'')+'>'+s+'</option>';}).join('')+'</select></div>'
      +'<div class="full"><label>Evidence</label><textarea id="wf_ev">'+esc(f.evidence||"")+'</textarea></div>'
      +'<div class="full"><label>Notes</label><textarea id="wf_notes">'+esc(f.notes||"")+'</textarea></div>'
      +'<div class="full"><button class="ws-add-btn" id="wf_save">'+(f.id?"Save changes":"Add finding")+'</button> <button class="ws-back" data-fcancel="1">cancel</button></div></div>';
  }

  /* ---- P1: guided plan-step card (teaching re-derived at render; no stored copy) ---- */
  function mtoGuidedOn(){try{return localStorage.getItem('mto_mode')!=='standard';}catch(_){return true;}}
  function phaseKeyOf(p){
    if(p.phaseKey)return p.phaseKey;
    if(typeof OA!=='undefined'&&OA.phaseName){for(var k in OA.phaseName){if(OA.phaseName[k]===p.phase)return k;}}
    return "";
  }
  function toolRecOf(p){
    if(typeof oaAnyTool==='function'&&p.toolId){var t=oaAnyTool(p.toolId);if(t&&t.name&&t.id===p.toolId)return t;}
    if(typeof allTools==='function'){var all=allTools();for(var i=0;i<all.length;i++){if(all[i]&&(all[i].id===p.toolId||all[i].name===p.tool))return all[i];}}
    return null;
  }
  function pgRow(label,val,warn){return val?'<div class="pg-row'+(warn?' pg-warn':'')+'"><span class="pg-k">'+esc(label)+'</span><span class="pg-v">'+esc(val)+'</span></div>':'';}
  function pgList(label,arr){ if(!arr||!arr.length)return ''; return '<div class="pg-row"><span class="pg-k">'+esc(label)+'</span><span class="pg-v"><ul class="pg-ul">'+arr.map(function(s){return '<li>'+esc(s)+'</li>';}).join('')+'</ul></span></div>'; }
  function pgAuthLines(a){
    a=a||{};var L=[];
    if(a.roeAuth)L.push('<div><b>ROE authorization:</b> '+esc(a.roeAuth)+'</div>');
    if(a.roeCond)L.push('<div><b>ROE condition:</b> '+esc(a.roeCond)+'</div>');
    if(a.safeguard)L.push('<div><b>Testing safeguard:</b> '+esc(a.safeguard)+'</div>');
    if(a.execReady)L.push("<div><b>Execution readiness:</b> "+esc(a.execReady)+"</div>");
    if(a.clarify)L.push('<div><b>Needs clarification:</b> '+esc(a.clarify)+'</div>');
    return L.join('');
  }
  function pgAuthBlock(g){
    var L=pgAuthLines(g.auth);
    if(!L&&!g.authState)return '';
    return '<div class="pg-row"><span class="pg-k">Authorization — '+esc(g.authState||'')+'</span><span class="pg-v">'+(L||'—')+'</span></div>';
  }
  // Restore + render the structured field guide saved with a methodology step (Phase B / F-05).
  function planGuideStructured(g){
    var h='<div class="pg-body">';
    if(g.objective)h+=pgRow('Objective',g.objective);
    if(g.why)h+=pgRow('Why it matters',g.why);
    h+=pgList('What to check',g.checks);
    h+=pgList('\u2460 Identify',g.identify);
    h+=pgList('\u2461 Safely validate',g.validate);
    if(g.exploit&&g.exploit.length){
      h+=pgList('\u2462 Elevated exploitation'+(g.exploitAuthState?' ('+esc(g.exploitAuthState)+')':''),g.exploit);
      // full technique-level authorization object, restored from storage
      var ea=g.exploitAuth; if(ea&&(ea.roeAuth||ea.clarify||ea.roeCond||ea.safeguard||ea.execReady))
        h+='<div class="pg-row"><span class="pg-k">Tier authorization — '+esc(ea.state||g.exploitAuthState||'')+'</span><span class="pg-v">'+(pgAuthLines(ea)||'—')+'</span></div>';
    }
    if(g.tools&&g.tools.length){
      var tl=g.tools.map(function(t,i){var c=(g.toolClasses&&g.toolClasses[i])?(' ['+esc(g.toolClasses[i])+']'):'';return esc(t)+c;}).join(', ');
      h+=pgRow('Toolkit',tl);
    }
    if(g.expected)h+=pgRow('Expected observations',g.expected);
    h+=pgList('Evidence to collect',g.evidence);
    h+=pgAuthBlock(g);
    if(g.next)h+=pgRow('Next step',g.next);
    return h+'</div>';
  }
  function planGuide(p){
    if(typeof OA==='undefined')return '';
    if(p.guide&&typeof p.guide==='object'&&(p.guide.objective||(p.guide.identify&&p.guide.identify.length)||(p.guide.checks&&p.guide.checks.length)))
      return planGuideStructured(p.guide);
    var k=phaseKeyOf(p),tl=toolRecOf(p),O=OA;
    if(!k&&!tl)return '';
    var why=tl?((tl.sub||'')+(tl.tag?(' — '+tl.tag):'')):'';
    var usage=tl&&tl.usage?String(tl.usage).split('\n')[0]:'';
    var h='<div class="pg-body">';
    h+=pgRow('Objective',k?O.phaseObjective[k]:'');
    h+=pgRow('Why this tool',why);
    if(usage)h+='<div class="pg-row"><span class="pg-k">How to use</span><span class="pg-v"><code>'+esc(usage)+'</code>'+(tl?' <a class="pg-open" data-opentool="'+esc(tl.id)+'">full card \u2192</a>':'')+'</span></div>';
    h+=pgRow('What to look for',k?O.phaseLook[k]:'');
    h+=pgRow('Expected output',k?O.phaseExpect[k]:'');
    if(k&&O.phaseAuthNote[k])h+=pgRow('\u26a0 Authorization',O.phaseAuthNote[k],true);
    h+=pgRow('Validation',k?O.phaseValidation[k]:'');
    h+=pgRow('Next step',k?O.phaseNext[k]:'');
    return h+'</div>';
  }
  function planStepHtml(p,i){
    var guide=planGuide(p),open=mtoGuidedOn();
    var toggle=guide?'<button class="pg-toggle" data-pgtoggle="'+i+'">'+(open?'\u25be guide':'\u25b8 guide')+'</button>':'';
    var h='<div class="ws-plan"><div class="ws-plan-head"><span class="pt">'+esc(p.tool||"")+(p.phase?' <span class="pph">'+esc(p.phase)+'</span>':'')+'</span>'
      +toggle
      +'<button class="pg-analyze" data-analyze="'+i+'" title="Open the Output Analyzer with this engagement\u2019s scope + phase">\u2937 analyze output</button>'
      +'<select data-pstat="'+i+'">'+PSTATE.map(function(s){return '<option value="'+s+'"'+(s===(p.status||"todo")?' selected':'')+'>'+s+'</option>';}).join('')+'</select>'
      +'<input class="pn" data-pnote="'+i+'" value="'+esc(p.notes||"")+'" placeholder="notes…"></div>';
    if(guide)h+='<div class="pg-wrap'+(open?'':' pg-collapsed')+'" data-pgwrap="'+i+'">'+guide+'</div>';
    return h+'</div>';
  }

  /* ---- P3: phase-tied learning checkpoints (localStorage; non-blocking) ---- */
  function cpKey(eid,ph){return 'mto_cp_'+eid+'_'+ph;}
  function cpSeen(eid,ph){try{return localStorage.getItem(cpKey(eid,ph))==='1';}catch(_){return false;}}
  function cpMark(eid,ph){try{localStorage.setItem(cpKey(eid,ph),'1');}catch(_){}}
  function renderCheckpoints(e){
    if(typeof OA==='undefined'||!OA.checkpoints)return '';
    var phases=[],seen={};
    (e.plan||[]).forEach(function(p){var k=phaseKeyOf(p);if(k&&OA.checkpoints[k]&&!seen[k]){seen[k]=1;phases.push(k);}});
    if(!phases.length)return '';
    var h='<div class="ws-sec"><h4>Knowledge checks <span class="cp-sub">reinforce — never blocks testing</span></h4>';
    phases.forEach(function(k){
      var cp=OA.checkpoints[k],was=cpSeen(e.id,k);
      h+='<div class="cp-item"><div class="cp-q"><span class="cp-ph">'+esc(OA.phaseName[k]||k)+'</span> '+esc(cp.q)+'</div>'
        +'<div class="cp-row"><button class="cp-reveal" data-cp="'+esc(k)+'">'+(was?'Explanation':'Show explanation')+'</button></div>'
        +'<div class="cp-a'+(was?'':' cp-hidden')+'" data-cpa="'+esc(k)+'">'+esc(cp.a)+'</div></div>';
    });
    return h+'</div>';
  }

  /* ---- P4: engagement learning notes ---- */
  const NOTE_LABEL={discovery:"Discovered",learned:"Learned",question:"Question",rationale:"Why classified",help:"Need help"};
  function renderNotes(e){
    var notes=e.notes||[];
    var h='<div class="ws-sec"><h4>Learning notes <span class="cp-sub">your observations — kept with the engagement (secrets auto-redacted)</span></h4>';
    if(notes.length)notes.forEach(function(n){
      h+='<div class="nt-item"><div class="nt-meta"><span class="nt-kind nt-'+esc(n.kind)+'">'+esc(NOTE_LABEL[n.kind]||n.kind)+'</span>'
        +(n.phase?'<span class="nt-ph">'+esc(n.phase)+'</span>':'')+(n.tool?'<span class="nt-ph">'+esc(n.tool)+'</span>':'')
        +'<span class="nt-by">'+esc(n.author||"")+'</span><button class="nt-del" data-ndel="'+esc(n.id)+'">delete</button></div>'
        +'<div class="nt-body">'+esc(n.body)+'</div></div>';
    });
    else h+='<div class="ws-empty">No notes yet. Capture what you found, learned, or need help validating.</div>';
    h+='<div class="nt-add"><select id="nt_kind">'+Object.keys(NOTE_LABEL).map(function(k){return '<option value="'+k+'">'+esc(NOTE_LABEL[k])+'</option>';}).join('')+'</select>'
      +'<textarea id="nt_body" placeholder="Write a short note…"></textarea>'
      +'<button class="ws-add-btn" id="nt_save">+ Add note</button></div>';
    return h+'</div>';
  }

  /* ---- P6: mentor review loop ---- */
  async function saveReview(fid){
    const f=findById(fid);if(!f)return;
    const stEl=document.querySelector('[data-rvstat="'+fid+'"]');
    const cmtEl=document.querySelector('[data-rvcmt="'+fid+'"]');
    const payload=Object.assign({},f,{reviewStatus:stEl?stEl.value:"draft",reviewComment:cmtEl?cmtEl.value:"",reviewedAt:new Date().toISOString()});
    await apiSend("findings/"+encodeURIComponent(fid),"PUT",payload);
    renderDetail();
  }
  function fFilterBar(e){
    var counts={all:(e.findings||[]).length,"needs-review":0,approved:0};
    (e.findings||[]).forEach(function(f){var r=f.reviewStatus||"draft";if(r==="needs-review")counts["needs-review"]++;if(r==="approved")counts.approved++;});
    var opts=[["all","All"],["needs-review","Needs review"],["approved","Approved"]];
    return '<span class="ff-bar">'+opts.map(function(o){return '<button class="ff'+(wsFindFilter===o[0]?' on':'')+'" data-findfilter="'+o[0]+'">'+o[1]+' ('+(counts[o[0]]||0)+')</button>';}).join('')+'</span>';
  }
  function fFilterFn(f){var r=f.reviewStatus||"draft";return wsFindFilter==="all"?true:r===wsFindFilter;}

  /* ---- P2: launch the Analyzer inside this engagement's context ---- */
  function wsLaunchAnalyzer(i){
    if(typeof OA==='undefined'||!wsEng)return;
    var p=(wsEng.plan||[])[i]||{};
    OA.ctx={eid:wsEng.id,engName:wsEng.name,scope:wsEng.scope||{},phase:p.phase||"",phaseKey:p.phaseKey||"",tool:p.tool||"",toolId:p.toolId||""};
    var b=document.querySelector('.modeswitch button[data-mode="analyzer"]');if(b)b.click();
    setTimeout(function(){
      var sel=document.getElementById('oa_tool');
      if(sel&&p.toolId){var opt=sel.querySelector('option[value="'+p.toolId+'"]');if(opt)sel.value=p.toolId;}
      if(typeof oaCtxBanner==='function')oaCtxBanner();
    },120);
  }

  async function renderDetail(){
    const el=bodyEl();el.innerHTML='<div class="ws-empty">Loading…</div>';
    try{wsEng=await apiGet("engagements/"+encodeURIComponent(wsCurrent));}
    catch(_){el.innerHTML='<button class="ws-back" data-back="1">← All engagements</button><div class="ws-empty">Couldn\'t load that engagement.</div>';return;}
    const e=wsEng,st=e.status||"scoping";
    let h='<button class="ws-back" data-back="1">← All engagements</button>';
    const stageTip='Stage is set automatically from the testing plan — no plan: scoping · work still open: testing · all plan items done or skipped: reporting. "Done" is set only when you close the engagement.';
    h+='<div class="ws-dh"><h2>'+esc(e.name)+'</h2><span class="eid2">'+esc(e.id)+'</span>'
      +(e.client?'<span class="ecl">'+esc(e.client)+'</span>':'')+'<span style="flex:1"></span>'
      +'<button class="ws-mode" data-glossary="1" title="VAPT concepts glossary">\ud83d\udcd6 Concepts</button>'
      +'<button class="ws-mode" data-modetoggle="1" title="Guided shows full teaching; Standard is lean for experienced testers">'+(mtoMode()==='guided'?'\u25c9 Guided':'\u25cb Standard')+'</button>'
      +'<span class="st-badge st-'+esc(st)+'" title="'+esc(stageTip)+'">'+esc(st)+'</span>'
      +'<span class="st-auto" title="'+esc(stageTip)+'">auto</span>'
      +(st==="done"
        ? '<button class="ws-back" data-reopen="1">Reopen</button>'
        : '<button class="ws-add-btn" data-done="1" style="padding:6px 12px;font-size:12px">Mark as done</button>')
      +'<button class="ws-add-btn" data-report="1" style="padding:6px 12px;font-size:12px">Generate report</button>'
      +'<button class="ws-back" data-engdel="1" style="color:var(--tp)">delete</button></div>';
    h+='<div class="ws-sec"><h4>Scope</h4>';
    const sk=Object.keys(e.scope||{});
    if(!sk.length)h+='<div class="ws-empty">No scope recorded.</div>';
    else sk.forEach(function(k){h+='<div class="ws-scope-row"><span class="k">'+esc(k)+'</span><span class="vv">'+esc(scopeVal(e.scope[k]))+'</span></div>';});
    h+='</div><div class="ws-sec"><h4>Testing plan</h4>';
    if(!(e.plan&&e.plan.length))h+='<div class="ws-empty">No testing plan yet. Scope this engagement in the Engagement Scoper to generate one.</div>';
    else e.plan.forEach(function(p,i){h+=planStepHtml(p,i);});
    h+='</div>';
    h+=renderCheckpoints(e);
    h+='<div class="ws-sec"><h4>Findings '+fFilterBar(e)+'</h4>';
    const fsAll=e.findings||[];const fs=fsAll.filter(fFilterFn);
    if(!fsAll.length)h+='<div class="ws-empty">No findings yet.</div>';
    else if(!fs.length)h+='<div class="ws-empty">No findings match this filter.</div>';
    else fs.forEach(function(f){h+=findingCard(f);});
    h+='<div style="margin-top:10px">'+(wsAddingFinding?findingForm(wsEditFid?findById(wsEditFid):null):'<button class="ws-add-btn" data-fadd="1">+ Add finding</button>')+'</div></div>';
    h+=renderNotes(e);
    el.innerHTML=h;
  }

  async function saveEng(){if(!wsEng)return;await apiSend("engagements/"+encodeURIComponent(wsEng.id),"PUT",{name:wsEng.name,client:wsEng.client,status:wsEng.status,scope:wsEng.scope,plan:wsEng.plan});}
  function liveStage(){
    if(!wsEng)return "scoping";
    if(wsEng.status==="done")return "done";
    const plan=wsEng.plan||[];
    if(!plan.length)return "scoping";
    return plan.some(function(p){return p.status==="todo"||p.status==="doing";})?"testing":"reporting";
  }
  function updateStageBadge(){
    const b=document.querySelector(".ws-dh .st-badge");if(!b)return;
    const s=liveStage();b.className="st-badge st-"+s;b.textContent=s;
  }

  async function onClick(ev){
    const t=ev.target;
    const ot=t.closest("[data-opentool]");if(ot){ev.preventDefault();if(typeof oaOpenTool==='function')oaOpenTool(ot.getAttribute("data-opentool"));return;}
    const pgt=t.closest("[data-pgtoggle]");if(pgt){const i=pgt.getAttribute("data-pgtoggle");const w=document.querySelector('[data-pgwrap="'+i+'"]');if(w){const c=w.classList.toggle("pg-collapsed");pgt.textContent=(c?"\u25b8":"\u25be")+" guide";}return;}
    const an=t.closest("[data-analyze]");if(an){wsLaunchAnalyzer(+an.getAttribute("data-analyze"));return;}
    const cp=t.closest("[data-cp]");if(cp){const k=cp.getAttribute("data-cp");const a=document.querySelector('[data-cpa="'+k+'"]');if(a){a.classList.remove("cp-hidden");if(wsEng)cpMark(wsEng.id,k);cp.textContent="Explanation";}return;}
    if(t.id==="nt_save"){if(!wsEng)return;const kind=(document.getElementById("nt_kind")||{}).value||"discovery";const body=((document.getElementById("nt_body")||{}).value||"").trim();if(!body){const b=document.getElementById("nt_body");if(b)b.focus();return;}await apiSend("engagements/"+encodeURIComponent(wsEng.id)+"/notes","POST",{kind:kind,body:body});renderDetail();return;}
    const nd=t.closest("[data-ndel]");if(nd){if(confirm("Delete this note?")){await apiSend("notes/"+encodeURIComponent(nd.getAttribute("data-ndel")),"DELETE");renderDetail();}return;}
    const rv=t.closest("[data-rvsave]");if(rv){saveReview(rv.getAttribute("data-rvsave"));return;}
    const mtg=t.closest("[data-modetoggle]");if(mtg){mtoSetMode(mtoMode()==="guided"?"standard":"guided");renderDetail();return;}
    const ffb=t.closest("[data-findfilter]");if(ffb){wsFindFilter=ffb.getAttribute("data-findfilter");renderDetail();return;}
    const gl=t.closest("[data-glossary]");if(gl){openGlossary();return;}
    const op=t.closest("[data-open]");if(op){openEng(op.getAttribute("data-open"));return;}
    if(t.closest("[data-back]")){wsCurrent=null;wsEng=null;wsRender();return;}
    if(t.id==="ws_create"){
      const nm=(document.getElementById("ws_name")||{}).value||"",cl=(document.getElementById("ws_client")||{}).value||"";
      if(!nm.trim()){const n=document.getElementById("ws_name");if(n)n.focus();return;}
      const r=await apiSend("engagements","POST",{name:nm.trim(),client:cl.trim()});
      if(r.ok){const d=await r.json();openEng(d.id);}return;
    }
    if(t.closest("[data-engdel]")){
      if(wsEng&&confirm("Delete engagement "+wsEng.id+" and all its findings? This cannot be undone.")){
        await apiSend("engagements/"+encodeURIComponent(wsEng.id),"DELETE");wsCurrent=null;wsEng=null;wsRender();
      }return;
    }
    if(t.closest("[data-done]")){if(wsEng){wsEng.status="done";await saveEng();await renderDetail();}return;}
    if(t.closest("[data-reopen]")){if(wsEng){wsEng.status="scoping";await saveEng();await renderDetail();}return;}
    if(t.closest("[data-report]")){openReport();return;}
    if(t.closest("[data-fadd]")){wsAddingFinding=true;wsEditFid="";renderDetail();return;}
    if(t.closest("[data-fcancel]")){wsAddingFinding=false;wsEditFid="";renderDetail();return;}
    const fe=t.closest("[data-fedit]");if(fe){wsEditFid=fe.getAttribute("data-fedit");wsAddingFinding=true;renderDetail();return;}
    const ad=t.closest("[data-adel]");if(ad){ev.preventDefault();if(confirm("Remove this evidence file?")){await apiSend("attachments/"+encodeURIComponent(ad.getAttribute("data-adel")),"DELETE");renderDetail();}return;}
    const fd=t.closest("[data-fdel]");if(fd){if(confirm("Delete this finding?")){await apiSend("findings/"+encodeURIComponent(fd.getAttribute("data-fdel")),"DELETE");renderDetail();}return;}
    if(t.id==="wf_save"){
      function val(id){const e=document.getElementById(id);return e?e.value:"";}
      const f={title:val("wf_title"),source:val("wf_source"),affected:val("wf_affected"),severity:val("wf_sev"),verdict:val("wf_vd"),evidence:val("wf_ev"),notes:val("wf_notes")};
      if(!f.title.trim()){const e=document.getElementById("wf_title");if(e)e.focus();return;}
      if(wsEditFid)await apiSend("findings/"+encodeURIComponent(wsEditFid),"PUT",f);
      else await apiSend("engagements/"+encodeURIComponent(wsEng.id)+"/findings","POST",f);
      wsAddingFinding=false;wsEditFid="";renderDetail();return;
    }
  }
  async function onChange(ev){
    const t=ev.target;if(!wsEng)return;
    if(t.type==="file"&&t.getAttribute&&t.getAttribute("data-aadd")!=null){const fid=t.getAttribute("data-aadd");if(t.files&&t.files.length)wsUploadFiles(fid,t.files);t.value="";return;}
    const ps=t.getAttribute&&t.getAttribute("data-pstat");if(ps!=null&&t.tagName==="SELECT"){const i=+ps;if(wsEng.plan[i]){wsEng.plan[i].status=t.value;saveEng();updateStageBadge();}return;}
    const pn=t.getAttribute&&t.getAttribute("data-pnote");if(pn!=null){const i=+pn;if(wsEng.plan[i]){wsEng.plan[i].notes=t.value;saveEng();}return;}
  }
  (function bind(){const el=bodyEl();if(!el)return;el.addEventListener("click",onClick);el.addEventListener("change",onChange);})();

  /* ---- Report generation (print-to-PDF + Word .doc, no server libs) ---- */
  const SEVLABEL={C:"Critical",H:"High",M:"Medium",L:"Low",INFO:"Informational"};
  const SEVORDER=["C","H","M","L","INFO"];
  const VDLABEL={TP:"Confirmed (true positive)",FP:"False positive",NV:"Not validated"};
  const RPT_CSS='.rpt-wrap{background:#fff;color:#16181d;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;max-width:860px;margin:0 auto;padding:40px 48px;line-height:1.5}'
    +'.rpt-kicker{color:#800020;font-size:12px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase}'
    +'.rpt-title{border-bottom:3px solid #800020;padding-bottom:14px;margin-bottom:22px}'
    +'.rpt-title h1{margin:4px 0 10px;font-size:26px;color:#111}'
    +'.rpt-meta{display:flex;flex-wrap:wrap;gap:16px;font-size:13px;color:#444}'
    +'.rpt-wrap h2{color:#800020;font-size:16px;border-bottom:1px solid #e3d7da;padding-bottom:5px;margin:26px 0 12px}'
    +'.rpt-wrap h3{font-size:14px;margin:14px 0 8px}.rpt-wrap p{font-size:13.5px}.rpt-muted{color:#888}'
    +'.rpt-tbl{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0 4px}'
    +'.rpt-tbl th,.rpt-tbl td{border:1px solid #e0d6d9;padding:7px 10px;text-align:left;vertical-align:top}'
    +'.rpt-tbl th{background:#faf3f5;color:#333;font-weight:600}.rpt-total td{font-weight:700;background:#faf3f5}'
    +'.rpt-find{margin:14px 0;page-break-inside:avoid}.rpt-find-tbl th{width:170px;white-space:nowrap}'
    +'.rpt-find code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;background:#f4eef0;padding:1px 4px;border-radius:3px;word-break:break-word}'
    +'.rpt-evid{margin:8px 0 2px}.rpt-fig{margin:10px 0;page-break-inside:avoid}'
    +'.rpt-fig img{max-width:100%;border:1px solid #ddd;border-radius:4px;display:block}'
    +'.rpt-fig figcaption{font-size:11px;color:#777;margin-top:3px}.rpt-files{font-size:12.5px;color:#444;margin:6px 0}'
    +'.rpt-sev{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;color:#fff}'
    +'.rpt-sev.sev-C{background:#b4232f}.rpt-sev.sev-H{background:#d9663a}.rpt-sev.sev-M{background:#c9962a}.rpt-sev.sev-L{background:#3a78c2}.rpt-sev.sev-INFO{background:#6b7685}'
    +'.rpt-footer{margin-top:30px;padding-top:12px;border-top:1px solid #e3d7da;font-size:11px;color:#888}'
    +'@media(max-width:620px){.rpt-wrap{padding:22px 16px}.rpt-find-tbl th{width:auto;white-space:normal}.rpt-meta{gap:8px}}';
  function evidenceBlock(f,imgMap){
    const as=f.attachments||[];if(!as.length)return '';
    let h='';
    as.forEach(function(a){if(isImg(a.mime)){const src=imgMap&&imgMap[a.id];if(src)h+='<figure class="rpt-fig"><img src="'+src+'" alt="'+esc(a.filename)+'"><figcaption>'+esc(a.filename)+'</figcaption></figure>';}});
    const files=as.filter(function(a){return !isImg(a.mime);});
    if(files.length)h+='<p class="rpt-files"><b>Attached files:</b> '+files.map(function(a){return esc(a.filename);}).join(', ')+'</p>';
    return h?'<div class="rpt-evid">'+h+'</div>':'';
  }
  function reportInner(e,imgMap){
    const fs=e.findings||[],counts={C:0,H:0,M:0,L:0,INFO:0};
    fs.forEach(function(f){var s=f.severity||"M";if(counts[s]!=null)counts[s]++;});
    const day=new Date().toISOString().slice(0,10),total=fs.length;
    let h='<div class="rpt-title"><div class="rpt-kicker">Penetration Test Report</div><h1>'+esc(e.name)+'</h1>'
      +'<div class="rpt-meta">'+(e.client?'<span><b>Client:</b> '+esc(e.client)+'</span>':'')
      +'<span><b>Engagement:</b> '+esc(e.id)+'</span><span><b>Status:</b> '+esc(e.status||"scoping")+'</span>'
      +'<span><b>Generated:</b> '+day+'</span></div></div>';
    var approved=fs.filter(function(f){return (f.reviewStatus||"draft")==="approved";}).length;
    h+='<h2>Executive summary</h2><p>This assessment of <b>'+esc(e.name)+'</b> recorded <b>'+total+'</b> finding'+(total===1?'':'s')
      +' across the tested scope. <b>'+approved+'</b> of '+total+' '+(approved===1?'has':'have')+' passed senior review. The severity breakdown is below; each finding should be validated and remediated according to its severity.</p>';
    h+='<table class="rpt-tbl"><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>';
    SEVORDER.forEach(function(s){h+='<tr><td><span class="rpt-sev sev-'+s+'">'+SEVLABEL[s]+'</span></td><td>'+counts[s]+'</td></tr>';});
    h+='<tr class="rpt-total"><td>Total</td><td>'+total+'</td></tr></tbody></table>';
    h+='<h2>Scope</h2>';
    const sk=Object.keys(e.scope||{});
    if(!sk.length)h+='<p class="rpt-muted">No scope recorded.</p>';
    else{h+='<table class="rpt-tbl"><tbody>';sk.forEach(function(k){h+='<tr><th style="width:38%;text-transform:capitalize">'+esc(k)+'</th><td>'+esc(scopeVal(e.scope[k]))+'</td></tr>';});h+='</tbody></table>';}
    h+='<h2>Methodology &amp; testing plan</h2>';
    if(!(e.plan&&e.plan.length))h+='<p class="rpt-muted">No testing plan recorded.</p>';
    else{h+='<table class="rpt-tbl"><thead><tr><th>Phase</th><th>Tool</th><th>Status</th></tr></thead><tbody>';
      e.plan.forEach(function(p){h+='<tr><td>'+esc(p.phase||"")+'</td><td>'+esc(p.tool||"")+'</td><td>'+esc(p.status||"todo")+'</td></tr>';});h+='</tbody></table>';}
    h+='<h2>Findings</h2>';
    if(!total)h+='<p class="rpt-muted">No findings recorded.</p>';
    else SEVORDER.forEach(function(s){
      fs.filter(function(f){return (f.severity||"M")===s;}).forEach(function(f){
        h+='<div class="rpt-find"><h3><span class="rpt-sev sev-'+s+'">'+SEVLABEL[s]+'</span> '+esc(f.title)+'</h3>'
          +'<table class="rpt-tbl rpt-find-tbl"><tbody>'
          +(f.affected?'<tr><th>Affected asset</th><td>'+esc(f.affected)+'</td></tr>':'')
          +'<tr><th>Status</th><td>'+esc(VDLABEL[f.verdict]||f.verdict||"")+'</td></tr>'
          +'<tr><th>Review</th><td>'+esc((RV_LABEL[f.reviewStatus]||f.reviewStatus||"Draft"))+(f.reviewComment?' — '+esc(f.reviewComment):'')+'</td></tr>'
          +(f.source?'<tr><th>Source</th><td>'+esc(f.source)+'</td></tr>':'')
          +(f.evidence?'<tr><th>Evidence</th><td><code>'+esc(f.evidence)+'</code></td></tr>':'')
          +(f.notes?'<tr><th>Notes / remediation</th><td>'+esc(f.notes)+'</td></tr>':'')
          +'</tbody></table>'+evidenceBlock(f,imgMap)+'</div>';
      });
    });
    h+='<div class="rpt-footer">Generated by Maroon Threat Ops // Toolkit — internal use, authorized testing only · '+day
      +'. Findings marked "Not validated" are leads requiring manual confirmation before reporting to the client.</div>';
    return h;
  }
  function fetchDataURL(url){return fetch(url,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.blob();}).then(function(b){return new Promise(function(res,rej){const fr=new FileReader();fr.onload=function(){res(fr.result);};fr.onerror=function(){rej(0);};fr.readAsDataURL(b);});});}
  async function openReport(){
    if(!wsEng)return;
    let ov=document.getElementById("ws_report");
    if(!ov){ov=document.createElement("div");ov.id="ws_report";document.body.appendChild(ov);}
    const imgMap={},tasks=[];
    (wsEng.findings||[]).forEach(function(f){(f.attachments||[]).forEach(function(a){if(isImg(a.mime))tasks.push(fetchDataURL('api/attachments/'+encodeURIComponent(a.id)).then(function(d){imgMap[a.id]=d;}).catch(function(){}));});});
    if(tasks.length){
      ov.innerHTML='<div class="rpt-bar"><span style="padding:8px 4px;color:var(--muted)">Preparing report… embedding '+tasks.length+' evidence image'+(tasks.length===1?'':'s')+'</span></div>';
      ov.style.display="block";document.body.classList.add("rpt-open");
      await Promise.all(tasks);
    }
    const inner=reportInner(wsEng,imgMap);
    ov.innerHTML='<div class="rpt-bar"><button id="rpt_print" class="ws-add-btn">Print / Save as PDF</button>'
      +'<button id="rpt_doc" class="ws-add-btn">Download Word (.doc)</button>'
      +'<button id="rpt_close" class="ws-back" style="margin-left:auto">Close</button></div>'
      +'<div class="rpt-scroll"><style>'+RPT_CSS+'</style><div class="rpt-wrap">'+inner+'</div></div>';
    ov.style.display="block";document.body.classList.add("rpt-open");
    ov.querySelector("#rpt_print").onclick=function(){window.print();};
    ov.querySelector("#rpt_close").onclick=function(){ov.style.display="none";document.body.classList.remove("rpt-open");};
    ov.querySelector("#rpt_doc").onclick=function(){
      const doc='<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word"><head><meta charset="utf-8"><style>'+RPT_CSS+'</style></head><body><div class="rpt-wrap">'+inner+'</div></body></html>';
      const blob=new Blob(["﻿"+doc],{type:"application/msword"});
      const a=document.createElement("a");a.href=URL.createObjectURL(blob);
      a.download=(wsEng.id||"engagement")+"-report.doc";
      document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},100);
    };
  }

  /* hooks for the Scoper ("Save as engagement") and Output Analyzer ("Save as finding") */
  window.wsCreateFromScope=async function(payload){
    const r=await apiSend("engagements","POST",payload);
    if(!r.ok)return null;const d=await r.json();
    wsCurrent=d.id;wsEng=null;wsAddingFinding=false;wsEditFid="";
    const btn=document.querySelector('.modeswitch button[data-mode="workspace"]');
    if(btn)btn.click();else renderDetail();
    return d.id;
  };
  window.wsRenderGuideForTest=function(p){try{return planGuide(p);}catch(_){return '';}};  // test hook: Workspace guide restore
  window.wsGetEngagements=async function(){try{return await apiGet("engagements");}catch(_){return [];}};
  window.wsAddFinding=async function(engId,finding){try{const r=await apiSend("engagements/"+encodeURIComponent(engId)+"/findings","POST",finding);return r.ok;}catch(_){return false;}};
})();
</script>
</body>
</html>
