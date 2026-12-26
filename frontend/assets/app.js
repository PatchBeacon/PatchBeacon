import {$,state,t,el,button,api,query,segment,pill,table,panel,technical,kv,field,val,checked,optNum,
  formBox,showModal,closeModal,pager,notify,date,number,dash,refreshLanguage,storePreference,setExpiryHandler} from "./ui.js";
import {repositoryTemplate,notificationTemplate} from "./templates.js";

const NAV=[["dashboard","◈"],["hosts","▣"],["catalog","◉"],["findings","◇"],["repositories","▤"],["notifications","◉"],
  ["users","♙",true],["audit","≡",true],["account","⚙"]];
const LIMIT=50;
const admin=()=>state.user?.role==="admin";
const canScan=()=>["admin","operator"].includes(state.user?.role);
const statuses=[["","all"],...["VULNERABLE","PATCHED","NOT_AFFECTED","UNKNOWN"].map(x=>[x,x])];
const link=(label,fn)=>{const b=button("detail",fn,"link");b.textContent=String(label);return b;};
const hostPath=k=>"/hosts/"+segment(k);
const statusOf=h=>h.last_status==="RUNNING"?"RUNNING":h.scan_requested?"queued":h.last_display_status||h.last_status||"not_scanned";
const pageOffset=()=>Number(state.params.offset)||0;
let loginGeneration=0;

function signedOut(message=""){
  state.generation++;loginGeneration++;state.token=null;state.user=null;state.page="dashboard";state.params={};
  closeModal();$("view").replaceChildren();$("nav").replaceChildren();$("page-actions").replaceChildren();
  $("workspace").hidden=true;$("login").hidden=false;$("logout").hidden=true;$("identity").hidden=true;
  $("identity").textContent="";$("login-form").reset();$("login-error").textContent=message;
  $("login-form").elements.username.focus();
}
setExpiryHandler(()=>signedOut(t("session_expired")));

function nav(){
  $("nav").replaceChildren(...NAV.filter(n=>(!state.user.must_change_password||n[0]==="account")&&(!n[2]||admin())).map(([page,icon])=>
    el("button",{type:"button","aria-current":(page===state.page||(page==="hosts"&&state.page==="host"))?"page":null,
      onclick:()=>go(page)},el("span",{class:"nav-icon","aria-hidden":"true"},icon),t(page))));
}
function go(page,params={}){
  if(!state.token)return;
  state.page=state.user.must_change_password?"account":page;state.params={...params};closeModal();notify("");render();
}
async function render({background=false}={}){
  if(!state.token)return;
  const gen=++state.generation;
  if(!background){
  nav();
  const key=state.page==="host"?"hosts":state.page;
  $("page-title").textContent=state.page==="host"?state.params.host_key:t(key);
  $("page-description").textContent=t(key+"_desc");
  $("breadcrumb").textContent="PATCHBEACON / "+t(key).toUpperCase();
  $("page-actions").replaceChildren(button("refresh",render));
  if(state.page==="hosts"&&admin())$("page-actions").append(button("add_host",()=>hostForm(),""));
  if(state.page==="users"&&admin())$("page-actions").append(button("add_user",()=>userForm(),""));
  if(state.page==="host")$("page-actions").prepend(button("back",()=>go("hosts")));
  }
  const target=el("div",{},el("p",{class:"loading"},t("loading")));
  if(!background)$("view").replaceChildren(target);
  $("view").setAttribute("aria-busy","true");
  try{
    const page=state.page,params={...state.params};
    const output=await ({dashboard,hosts,host:hostDetail,catalog,findings,repositories,notifications,users,audit,account}[page]||dashboard)(params);
    if(gen===state.generation&&state.token){
      // Do not replace a view being used while a polling request was in flight.
      if(background&&($("modal").open||$("view").contains(document.activeElement)))return;
      target.replaceChildren(output);
      if(background)$("view").replaceChildren(target);
    }
  }catch(e){if(!background&&gen===state.generation&&state.token)target.replaceChildren(el("p",{class:"notice error",role:"alert"},e.message));}
  finally{if(gen===state.generation)$("view").setAttribute("aria-busy","false");}
}
// Queueing a scan is asynchronous; refresh visible pending/running rows
// without interrupting forms, historical pages, or hidden browser tabs.
window.setInterval(()=>{
  if(!state.token||document.hidden||$("modal").open||$("view").getAttribute("aria-busy")==="true"
      ||$("view").contains(document.activeElement))return;
  if(!["hosts","dashboard"].includes(state.page)&&
      !(state.page==="host"&&(state.params.tab||"history")==="history"&&!state.params.offset))return;
  if($("view").querySelector('.pill[title="queued"],.pill[title="RUNNING"]'))render({background:true});
},5000);
function metric(label,v,kind=""){
  return el("article",{class:"metric "+kind},el("span",{},t(label)),el("strong",{},number(v)));
}
function reasonSummary(reasons){
  if(!reasons?.length)return dash(null);
  return el("div",{},reasons.map(r=>{
    const description=t("partial_"+r.code);
    if(r.code==="known_limitations"){
      const open=(r.breakdown||[]).filter(x=>x.version_match!=="FIX_MET");
      return el("div",{class:"partial-reason"},
        el("strong",{},description),
        open.length?el("ul",{},open.map(x=>el("li",{},t(x.version_match)+": "+number(x.unique_cves)+" "+t("cve_count_unit")))):null,
        el("p",{class:"muted"},t("known_limitations_note")),
        el("details",{},el("summary",{},t("limitation_details")),
          el("p",{},t("known_limitation_total")+": "+number(r.count)+" · "+number(r.unique_cves)+" "+t("cve_count_unit")),
          el("ul",{},(r.breakdown||[]).map(x=>el("li",{},t(x.version_match)+": "+number(x.count)+" "+t("rule_count_unit"))))));
    }
    const context=[r.distribution,r.release].filter(Boolean).join(" ");
    const details=r.expected?.join(", ")||r.feeds?.map(f=>f.source+" ("+date(f.checked_at)+")").join(", ")||"";
    return el("div",{class:"partial-reason"},el("strong",{},description+(r.count!=null?" ("+number(r.count)+")":"")),
      context||details?el("div",{class:"muted"},[context,details].filter(Boolean).join(" · ")):null,
      r.issues?.length?el("ul",{},r.issues.map(x=>el("li",{},t(x)))):null,
      r.repositories?.length?el("ul",{},r.repositories.map(x=>el("li",{},[...(x.origins||[]),x.suite,x.component].filter(Boolean).join(" ")||dash(x.id)," — "+t(x.status),el("div",{class:"muted"},dash(x.id),x.manual_trust&&x.manual_trust!=="automatic"?" · "+t("manual_trust_"+x.manual_trust):"")))):null,
      r.breakdown?.length?el("ul",{},r.breakdown.map(x=>el("li",{},t("finding_reason_"+x.reason)+": "+number(x.count)))):null);
  }));
}
function hostRows(rows,compact=false){
  return table(compact?["host_key","host_status","last_assessment"]:["host_key","hostname","enabled","host_status","partial_reason","interval","next_scan","last_assessment","actions"],
    rows.map(h=>{
      const id=link(h.host_key,()=>go("host",{host_key:h.host_key}));
      return compact?[id,pill(statusOf(h)),date(h.last_assessed_at)]:[
        id,h.hostname,pill(h.enabled?"enabled":"disabled"),el("div",{},pill(statusOf(h)),h.last_status==="RUNNING"?el("div",{class:"muted"},t("scan_stage_"+h.last_stage)):h.last_error_code?el("div",{class:"muted"},t(h.last_error_code)):null),reasonSummary(h.partial_reasons),number(h.interval_minutes),
        date(h.next_scan_at),date(h.last_assessed_at),hostActions(h)];
    }));
}
function hostActions(h){
  const actions=el("div",{class:"actions"});
  if(canScan())actions.append(button("scan",async()=>{
    await api(hostPath(h.host_key)+"/scan",{method:"POST"});await render();notify(t("scan_queued"));
  },"secondary",!h.enabled));
  if(admin()){
    actions.append(button("edit_host",()=>hostForm(h.host_key)));
    actions.append(button(h.enabled?"disable":"enable",async()=>{
      if(h.enabled&&!window.confirm(t("confirm_disable")))return;
      await api(hostPath(h.host_key)+"/state",{method:"PATCH",body:{enabled:!h.enabled}});
      await render();notify(t("saved"));
    },h.enabled?"danger":"secondary"));
  }
  return actions;
}
async function dashboard(){
  const [o,h,n]=await Promise.all([api("/overview"),api("/hosts?limit=8"),api("/notifications?limit=6")]);
  return el("div",{},
    el("div",{class:"metric-grid"},metric("total_hosts",o.hosts),metric("enabled_hosts",o.enabled_hosts,"good"),
      metric("vulnerable_rule_observations",o.vulnerable_rule_observations,"danger"),metric("unknown_rule_observations",o.unresolved_rule_observations??o.unknown_rule_observations,"warning"),metric("fix_needed_rule_observations",o.fix_needed_rule_observations,"warning"),metric("version_assessed_hosts",o.version_assessed_hosts)),
    panel("coverage",el("div",{class:"metric-grid"},metric("running_hosts",o.running_hosts),metric("queued_hosts",o.queued_hosts),
      metric("partial_hosts",o.incomplete_hosts??o.partial_hosts,"warning"),metric("limited_hosts",o.limited_hosts??0,"good"),metric("failed_hosts",o.failed_hosts,"danger"),
      metric("never_assessed_hosts",o.never_assessed_hosts)),el("p",{class:"muted"},t("coverage_note")),el("p",{class:"muted"},t("coverage_limitations_note"))),
    el("div",{class:"split"},panel("recent_hosts",hostRows(h,true),el("div",{class:"pager"},button("view_all",()=>go("hosts")))),
      panel("recent_events",eventTable(n,true),el("div",{class:"pager"},button("view_all",()=>go("notifications"))))));
}
async function hosts(params){
  const offset=params.offset||0,rows=await api(query("/hosts",{limit:LIMIT,offset}));
  const content=panel(null,hostRows(rows));pager(content,offset,LIMIT,rows.length,o=>go("hosts",{offset:o}));return content;
}
async function hostForm(key=null){
  const session=state.token;
  const data=key?await api(hostPath(key)+"/config"):{port:22,interval_minutes:30};
  if(session!==state.token)return;
  const observed=el("p",{class:"form-hint","aria-live":"polite"});
  const probeButton=button("ssh_probe",async()=>{
    const result=await api("/ssh/host-key",{method:"POST",body:{hostname:val(form,"hostname"),port:Number(val(form,"port"))}});
    observed.textContent=t("ssh_observed")+" "+result.algorithm+" "+result.fingerprint;
  });
  const form=formBox([
    field("host_key","host_key",key||"",{required:true,readOnly:Boolean(key),maxlength:128,pattern:"[A-Za-z0-9][A-Za-z0-9_.\\-]{0,127}"}),
    field("hostname","hostname",data.hostname,{required:true,maxlength:253}),
    field("username","ssh_user",data.username,{required:true,maxlength:64}),
    field("port","port",data.port,{type:"number",required:true,min:1,max:65535}),
    field("auth_method","ssh_auth_method",data.auth_method||"key",{options:[["key","ssh_key_auth"],["password","ssh_password_auth"]]}),
    field("identity_file","identity_file",data.identity_file,{maxlength:128}),
    field("known_hosts","known_hosts",data.known_hosts,{maxlength:128}),
    field("ssh_password","ssh_password","",{type:"password",autocomplete:"new-password",maxlength:1024}),
    field("host_fingerprint","ssh_fingerprint",data.host_fingerprint,{maxlength:50,wide:true}),
    el("div",{class:"wide",id:"ssh-probe"},probeButton,observed,el("p",{class:"form-hint"},t("ssh_fingerprint_hint")),el("p",{class:"form-hint"},t("ssh_password_hint"))),
    field("interval_minutes","interval",data.interval_minutes,{type:"number",required:true,min:5,max:10080}),
    field("scan_timeout_seconds","timeout",data.scan_timeout_seconds,{type:"number",min:30,max:3600}),
    field("verify_installed","integrity_limit",data.verify_installed,{type:"number",min:1,max:1000}),
    field("upstream_release","upstream_release",data.upstream_release,{maxlength:32}),
    field("live_policy","live_policy",data.live_policy,{maxlength:128,wide:true}),
    field("cache_only","cache_only",data.cache_only,{type:"checkbox"})
  ],async f=>{
    const host=val(f,"host_key"),body={hostname:val(f,"hostname"),username:val(f,"username"),
      auth_method:val(f,"auth_method"),port:Number(val(f,"port")),
      interval_minutes:Number(val(f,"interval_minutes")),scan_timeout_seconds:optNum(f,"scan_timeout_seconds"),
      verify_installed:optNum(f,"verify_installed"),upstream_release:val(f,"upstream_release")||null,
      live_policy:val(f,"live_policy")||null,cache_only:checked(f,"cache_only")};
    if(body.auth_method==="password"){
      body.host_fingerprint=val(f,"host_fingerprint").trim();
      const password=val(f,"ssh_password");
      if(password)body.ssh_password=password;
      if(!password&&(!key||data.auth_method!=="password"||body.hostname!==data.hostname||body.username!==data.username||body.port!==data.port||body.host_fingerprint!==data.host_fingerprint))throw new Error(t("ssh_password_required"));
      if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(body.host_fingerprint))throw new Error(t("ssh_fingerprint_hint"));
    }else{
      body.identity_file=val(f,"identity_file");body.known_hosts=val(f,"known_hosts");
    }
    await api(hostPath(host),{method:key?"PUT":"POST",body});
    f.reset();closeModal();go("host",{host_key:host});notify(t("saved"));
  },"host_hint");
  function mode(){
    const password=val(form,"auth_method")==="password";
    for(const [name,visible,required] of [["identity_file",!password,true],["known_hosts",!password,true],["ssh_password",password,!key||data.auth_method!=="password"],["host_fingerprint",password,true]]){
      const input=form.elements.namedItem(name);input.disabled=!visible;input.required=visible&&required;input.closest("label").hidden=!visible;
    }
    form.querySelector("#ssh-probe").hidden=!password;
  }
  form.elements.namedItem("auth_method").addEventListener("change",mode);
  mode();showModal(key?"edit_host":"add_host",form);
}
function tabs(items,current,change){
  return el("div",{class:"tabs"},items.map(k=>el("button",{type:"button",class:"secondary",
    "aria-pressed":String(k===current),onclick:()=>change(k)},t(k))));
}
function historyTables(data,key){
  const box=el("div",{},panel("history",table(["time","trigger","status","partial_reason","stage","error_code","snapshot"],
    data.scan_runs.map(r=>[date(r.started_at),t(r.trigger),pill(r.display_status||r.status),reasonSummary(r.partial_reasons),r.stage?t("scan_stage_"+r.stage):dash(null),r.error_code?t(r.error_code):dash(null),r.snapshot_id?link("#"+r.snapshot_id,()=>go("host",{host_key:key,tab:"packages",snapshot_id:r.snapshot_id})):dash(r.snapshot_id)]))),
    panel("assessments",table(["time","distribution","release","VULNERABLE","UNKNOWN","assessment"],
      data.assessments.map(a=>[date(a.assessed_at),dash(a.distribution),dash(a.release),
        number(a.status_counts?.VULNERABLE),number(a.status_counts?.UNKNOWN),
        link("#"+a.id,()=>go("host",{host_key:key,tab:"findings",assessment_id:a.id,snapshot_id:a.snapshot_id}))]))));
  return box;
}
async function hostDetail(params){
  const key=params.host_key,tab=params.tab||"history",offset=params.offset||0;
  const history=await api(query(hostPath(key)+"/history",{limit:LIMIT,offset:tab==="history"?offset:0}));
  const latest=history.assessments[0],scan=history.scan_runs.find(r=>r.snapshot_id);
  const assessmentId=params.assessment_id||latest?.id;
  const selected=history.assessments.find(a=>a.id===assessmentId);
  const snapshotId=params.snapshot_id||selected?.snapshot_id||latest?.snapshot_id||scan?.snapshot_id;
  const change=(values)=>go("host",{host_key:key,tab,assessment_id:assessmentId,snapshot_id:snapshotId,...values});
  const result=el("div",{},tabs(["history","findings","packages","repositories"],tab,k=>change({tab:k,offset:0,status:undefined,cve:undefined,version_match:undefined,finding_view:undefined})));
  if(tab==="history"){
    if(offset===0&&history.scan_runs[0]?.status==="PARTIAL")result.append(panel(history.scan_runs[0].display_status==="OK_WITH_LIMITATIONS"?"limitations":"partial_reason",reasonSummary(history.scan_runs[0].partial_reasons)));
    result.append(historyTables(history,key));pager(result,offset,LIMIT,Math.max(history.scan_runs.length,history.assessments.length),o=>change({offset:o}));
  }else if(tab==="findings"){
    if(!assessmentId)result.append(panel(null,el("p",{class:"muted"},t("no_assessment"))));
    else{
      const data=await api(query("/assessments/"+segment(assessmentId),{limit:LIMIT,offset,cve:params.cve,status:params.status,version_match:params.version_match,finding_view:params.finding_view||"open"}));
      result.append(panel("assessment",kv([["assessment","#"+assessmentId],["time",date(data.assessed_at)],["snapshot",data.snapshot_id]]),
        el("p",{class:"muted"},t("coverage_note")),data.summary.fix_needed_rule_observations!=null?el("div",{class:"metric-grid"},metric("fix_needed_cves",data.summary.fix_needed_cves,"warning"),metric("fix_needed_packages",data.summary.fix_needed_packages,"warning"),data.summary.pro_fix_needed_cves!=null?metric("pro_fix_needed_cves",data.summary.pro_fix_needed_cves,"warning"):null,metric("updatable_packages",data.summary.updatable_packages)):el("p",{class:"muted"},t("version_rescan")),el("p",{class:"form-hint"},t("version_match_note")),data.summary.partial_reasons?.length?reasonSummary(data.summary.partial_reasons):null,technical(data.summary)));
      result.append(el("p",{class:"form-hint"},t("finding_view_note")));
      result.append(findingFilter(params,false,v=>change({...v,offset:0})));
      result.append(panel(null,findingTable(data.findings.map(details=>({host_key:key,assessment_id:assessmentId,details})),false)));
      pager(result,offset,LIMIT,data.findings.length,o=>change({offset:o}));
    }
  }else if(!snapshotId){result.append(panel(null,el("p",{class:"muted"},t("no_snapshot"))));}
  else if(tab==="packages"){
    const rows=await api(query("/snapshots/"+segment(snapshotId)+"/packages",{limit:LIMIT,offset}));
    result.append(panel("packages",kv([["snapshot",snapshotId]]),table(["package","version","architecture","source","vendor"],
      rows.map(p=>[p.name,p.version,p.architecture,dash(p.source_name),dash(p.vendor)]))));
    pager(result,offset,LIMIT,rows.length,o=>change({offset:o}));
  }else if(tab==="repositories"){
    result.append(await repoReport(snapshotId));
  }
  return result;
}
function findingFilter(params,host,apply){
  const f=el("form",{class:"toolbar"},host?field("host_key","host_filter",params.host_key||"",{maxlength:128}):null,
    field("cve","cve_filter",params.cve||"",{pattern:"CVE-[0-9]{4}-[0-9]{4,}",maxlength:40}),
    field("finding_view","finding_view",params.finding_view||"open",{options:[["open","finding_view_open"],["actionable","finding_view_actionable"],["unresolved","finding_view_unresolved"],["resolved","finding_view_resolved"],["all","all"]]}),
    field("status","status",params.status||"",{options:statuses}),
    field("version_match","version_match",params.version_match||"",{options:[["","all"],["FIX_NEEDED","FIX_NEEDED"],["FIX_REQUIRES_UBUNTU_PRO","FIX_REQUIRES_UBUNTU_PRO"],["FIX_NEEDED_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO"],["NO_FIX_AVAILABLE","NO_FIX_AVAILABLE"],["VENDOR_INVESTIGATING","VENDOR_INVESTIGATING"],["FIX_DEFERRED","FIX_DEFERRED"],["FIX_IN_PROGRESS","FIX_IN_PROGRESS"],["WILL_NOT_FIX","WILL_NOT_FIX"],["VENDOR_STATUS_UNCLEAR","VENDOR_STATUS_UNCLEAR"],["FIX_MET","FIX_MET"],["VERSION_UNDETERMINED","VERSION_UNDETERMINED"]]}),
    el("button",{type:"submit"},t("filter")),button("clear",()=>apply({host_key:host?"":params.host_key,cve:"",status:"",version_match:"",finding_view:"open"})));
  f.addEventListener("submit",e=>{e.preventDefault();apply({host_key:host?val(f,"host_key"):params.host_key,cve:val(f,"cve"),status:val(f,"status"),version_match:val(f,"version_match"),finding_view:val(f,"finding_view")});});return f;
}
function versionReason(f){
  if(f.version_match_reason)return t("finding_reason_"+f.version_match_reason);
  if(f.version_match==="VERSION_UNDETERMINED"&&!f.fixed_version)return t("finding_reason_no_fixed_version");
  return t("version_rescan_reason");
}
function fixChannelCell(f){
  return el("div",{},dash(f.fixed_version),f.fix_channel?el("div",{},pill(f.fix_channel)):null);
}
function versionCell(f){
  return el("div",{},pill(f.version_match),f.version_match&&!["FIX_MET","FIX_NEEDED"].includes(f.version_match)?el("div",{class:"muted"},versionReason(f)):null);
}
function findingTable(rows,host=true){
  return table([...(host?["host_key"]:[]),"cve","package","installed_version","fixed_version","version_match","status","repository_fix","repo_evidence","detail"],
    rows.map(r=>{const f=r.details;return [...(host?[link(r.host_key,()=>go("host",{host_key:r.host_key,tab:"findings",assessment_id:r.assessment_id}))]:[]),
      link(f.cve,()=>findingDetail(r)),f.package+" / "+dash(f.architecture),dash(f.rule?.package_kind==="source"?f.installed_source_version:f.installed_version),fixChannelCell(f),
      versionCell(f),pill(f.status),pill(f.repository_fix),pill(f.repository_intelligence?.status),button("detail",()=>findingDetail(r))];}));
}
function externalLink(url,label){
  try{
    const parsed=new URL(url);
    if(parsed.protocol!=="https:"||parsed.username||parsed.password||parsed.port)return null;
    return el("a",{href:parsed.href,target:"_blank",rel:"noopener noreferrer"},label);
  }catch{return null;}
}
function sourceLinks(links,cve,preferred){
  const groups=[["cert","cert_links"],["distribution","distro_links"],["distribution_advisory","distro_advisory_links"],["advisory","other_advisory_links"]];
  const ordered=[...links].sort((a,b)=>Number(b.distribution===preferred)-Number(a.distribution===preferred));
  const sections=groups.map(([kind,label])=>{
    const rows=ordered.filter(x=>x.kind===kind);
    const list=rows.map(x=>el("li",{},externalLink(x.url,x.label+(x.format==="csaf"?" ("+t("source_csaf")+")":"")),
      x.distribution&&x.label!==x.distribution?" — "+x.distribution:"",
      preferred&&x.distribution===preferred?" · "+t("matching_distro"):""));
    return el("section",{},el("h3",{},t(label)),rows.length?el("ul",{},list):el("p",{class:"muted"},t("no_source_links")));
  });
  return panel("source_links",el("p",{},externalLink("https://www.cve.org/CVERecord?id="+encodeURIComponent(cve),t("catalog_official"))),
    sections,el("p",{class:"muted"},t("source_links_note")));
}
async function findingDetail(row){
  const session=state.token;
  const f=row.details;
  const [advisories,timeline,links]=await Promise.all([api("/cves/"+segment(f.cve)+"/advisories?limit=50"),
    api(query(hostPath(row.host_key)+"/cves/"+segment(f.cve),{limit:30})),api(query("/cves/"+segment(f.cve)+"/links",{assessment_id:row.assessment_id}))]);
  if(session!==state.token)return;
  showModal(f.cve,el("div",{},kv([["host_key",row.host_key],["package",f.package],["installed_version",dash(f.installed_version)],["source_version",dash(f.installed_source_version)],["version_match",versionCell(f)],
    ["fixed_version",dash(f.fixed_version)],["fix_channel",f.fix_channel?pill(f.fix_channel):dash(null)],["fix_channel_observation",f.fix_channel&&f.fix_channel!=="UBUNTU_STANDARD"?t(f.fix_channel_configured===true?"fix_channel_seen":"fix_channel_not_seen"):dash(null)],["status",pill(f.status)],["repository_fix",pill(f.repository_fix)],["repo_evidence",pill(f.repository_intelligence?.status)]]),
    el("p",{class:"muted"},t("coverage_note")),sourceLinks(links,f.cve,f.rule_distribution),technical(f,"rule"),
    panel("advisories",table(["vendor","repo_id","version","time"],advisories.map(a=>[a.provider,a.tracking_id,a.version,date(a.release_date)]))),
    panel("timeline",table(["time","status","detail"],timeline.observations.map(o=>[date(o.assessed_at),
      pill(o.observation),technical(o.findings)])))));
}
async function catalog(params){
  const offset=params.offset||0, since=params.since||"", cve=params.cve||"";
  const result=await api(query("/cves",{since,cve,include_undated:Boolean(params.include_undated),limit:LIMIT,offset}));
  const filters=formBox([
    field("since","catalog_since",since,{type:"date"}),
    field("cve","cve_filter",cve,{maxlength:40}),
    field("include_undated","catalog_undated",Boolean(params.include_undated),{type:"checkbox"})
  ],async f=>go("catalog",{since:val(f,"since"),cve:val(f,"cve").trim().toUpperCase(),include_undated:checked(f,"include_undated"),offset:0}),"catalog_note","filter");
  const content=panel(null,filters,el("div",{class:"toolbar"},button("catalog_clear",()=>go("catalog",{})),
    el("span",{class:"muted"},result.total==null?t("catalog_total_unknown"):t("catalog_total")+": "+number(result.total))),
    table(["cve","catalog_title","catalog_date","catalog_date_kind","catalog_sources","advisories","catalog_rules","detail"],
      result.items.map(r=>[link(r.cve,()=>catalogDetail(r)),dash(r.title),dash(r.effective_date),t("catalog_date_"+r.date_kind),
        r.sources.join(", "),number(r.advisory_count),number(r.rule_count),button("detail",()=>catalogDetail(r))])));
  content.append(el("div",{class:"pager"},el("span",{class:"muted"},t("page")+" "+(Math.floor(offset/LIMIT)+1)),
    button("previous",()=>go("catalog",{...params,offset:Math.max(0,offset-LIMIT)}),"secondary",offset===0),
    button("next",()=>go("catalog",{...params,offset:offset+LIMIT}),"secondary",!result.has_more)));
  return content;
}
async function catalogDetail(row){
  const session=state.token;
  const [advisories,links]=await Promise.all([api("/cves/"+segment(row.cve)+"/advisories?limit=100"),api("/cves/"+segment(row.cve)+"/links")]);
  if(session!==state.token)return;
  showModal(row.cve,el("div",{},kv([["catalog_title",dash(row.title)],["catalog_release",dash(row.release_date)],
    ["catalog_advisory_date",dash(row.advisory_date)],["catalog_sources",row.sources.join(", ")],
    ["catalog_rules",number(row.rule_count)],["advisories",number(row.advisory_count)]]),
    el("p",{class:"form-hint"},t("catalog_note")),
    sourceLinks(links,row.cve),
    panel("advisories",table(["vendor","repo_id","version","time"],advisories.map(a=>[a.provider,a.tracking_id,a.version,date(a.release_date)]))),
    el("p",{class:"muted"},t("catalog_revision_limit")),
    button("findings",()=>go("findings",{cve:row.cve}))));
}
async function findings(params){
  const offset=params.offset||0,rows=await api(query("/findings",{limit:LIMIT,offset,cve:params.cve,status:params.status,version_match:params.version_match,finding_view:params.finding_view||"open",host_key:params.host_key}));
  const content=panel(null,el("p",{class:"form-hint"},t("coverage_note")),el("p",{class:"form-hint"},t("version_match_note")),el("p",{class:"form-hint"},t("finding_view_note")),findingFilter(params,true,v=>go("findings",{...v,offset:0})),findingTable(rows));
  pager(content,offset,LIMIT,rows.length,o=>go("findings",{...params,offset:o}));return content;
}
function endpointText(repo){
  return (repo.endpoints||[]).map(x=>x.origin||"—").join(", ")||"—";
}
async function repoReport(snapshotId){
  const r=await api("/snapshots/"+segment(snapshotId)+"/repositories");
  const rows=r.repositories||[],candidates=r.candidates||[],integrity=r.installed_integrity;
  const result=el("div",{},panel(null,kv([["snapshot",snapshotId],["time",date(r.observed_at)],
    ["mode",t(r.mode==="cache_only"?"cache_only_status":r.mode)],["issues",(r.issues||[]).join(", ")||"—"]]),
    el("p",{class:"muted"},t("repo_note"))));
  result.append(el("p",{class:"form-hint"},t("repo_classification_note")),el("p",{class:"form-hint"},t("manual_trust_note")));
  const groups=["distribution","internal","external","unclassified"];
  for(const scope of groups){
    const rs=rows.filter(x=>(groups.includes(x.repository_classification)?x.repository_classification:"unclassified")===scope);
    result.append(panel(scope==="distribution"?"distribution_repositories":scope,
      table(["repo_id","enabled","endpoint","origin_hint","index_status","trust","manual_trust","detail"],rs.map(x=>[
      x.id,pill(x.enabled===true?"enabled":x.enabled===false?"disabled":"UNKNOWN"),
      el("div",{},endpointText(x),el("div",{class:"muted"},[x.suite,x.component].filter(Boolean).join(" "))),
      pill(x.origin_hint),pill(x.live_index_status||(r.mode==="cache_only"?"REPO_LIVE_NOT_REQUESTED":"UNKNOWN")),dash(x.live_trust_source),
      el("div",{},pill("manual_trust_"+(x.manual_trust||"trusted")),
        x.manual_trust_actor?el("div",{class:"muted"},x.manual_trust_actor+" · "+date(x.manual_trust_changed_at)):el("div",{class:"muted"},t("manual_trust_default")),
        admin()&&x.manual_trust_editable?button("edit_repository_trust",()=>repositoryTrustForm(snapshotId,x)):null),
      technical(x)]))));
  }
  const decisions=new Map();
  for(const repo of rows){
    if(!decisions.has(repo.id))decisions.set(repo.id,new Set());
    decisions.get(repo.id).add(repo.manual_trust||"trusted");
  }
  function candidateDecision(id){
    const choices=decisions.get(id);
    return choices?.has("untrusted")?"untrusted":choices?.size===1&&choices.has("trusted")?"trusted":"automatic";
  }
  const candidateBox=panel("candidates"),filter=el("input",{type:"search","aria-label":t("package"),placeholder:t("package")});
  const container=el("div",{});let offset=0;
  function showCandidates(){
    const match=candidates.filter(x=>String(x.name).toLowerCase().includes(filter.value.toLowerCase()));
    container.replaceChildren(table(["package","version","architecture","repo_id","artifact","availability","trust","manual_trust"],
      match.slice(offset,offset+LIMIT).map(x=>[x.name,x.version,x.architecture,x.repository_id,pill(x.artifact_status),
        pill(x.artifact_availability),pill(x.artifact_trust),pill("manual_trust_"+candidateDecision(x.repository_id))])));
    pager(container,offset,LIMIT,match.slice(offset,offset+LIMIT).length,o=>{offset=o;showCandidates();});
  }
  filter.addEventListener("input",()=>{offset=0;showCandidates();});candidateBox.append(filter,container);showCandidates();result.append(candidateBox);
  if(integrity)result.append(panel("integrity",kv([["packages",number(integrity.total_packages)],["integrity_limit",number(integrity.checked)]]),
    table(["package","version","architecture","status"],(integrity.results||[]).map(x=>[x.package,x.version,x.architecture,pill(x.status)]))));
  return result;
}
function repositoryTrustForm(snapshotId,repo){
  const form=formBox([
    field("decision","manual_trust",repo.manual_trust==="untrusted"?"untrusted":"trusted",{options:[["trusted","manual_trust_trusted"],["untrusted","manual_trust_untrusted"]]}),
    field("confirm","manual_trust_confirm",false,{type:"checkbox",required:true})
  ],async f=>{
    if(!checked(f,"confirm"))throw new Error(t("manual_trust_confirm"));
    await api("/snapshots/"+segment(snapshotId)+"/repositories/"+segment(repo.ordinal)+"/trust",{method:"PUT",body:{decision:val(f,"decision")}});
    closeModal();await render();notify(t("saved"));
  },"manual_trust_note");
  showModal("edit_repository_trust",el("div",{},el("p",{},repo.id+" · "+endpointText(repo)),form));
}
async function repositories(params){
  const offset=params.offset||0,rows=await api(query("/hosts",{limit:LIMIT,offset}));
  const content=panel("select_host",table(["host_key","host_status","snapshot","repositories"],rows.map(h=>[
    h.host_key,pill(statusOf(h)),dash(h.latest_inventory_id),button("repositories",()=>go("host",{host_key:h.host_key,tab:"repositories",snapshot_id:h.latest_inventory_id}),
      "secondary",!h.latest_inventory_id)])));
  pager(content,offset,LIMIT,rows.length,o=>go("repositories",{offset:o}));
  return el("div",{},content,admin()?await repositoryConfiguration():null);
}
async function repositoryConfiguration(){
  const p=panel("configuration",el("p",{class:"form-hint"},t("config_note")),
    button("policy_config",()=>showModal("policy_config",repositoryTemplate()),""));
  try{
    const c=await api("/configuration/repositories");
    p.append(el("p",{class:"form-hint"},t("policy_file")),
      kv([["max_artifacts",number(c.max_artifacts)],["builtin_docker",pill(c.builtin_docker?"enabled":"disabled")],
        ["builtin_distribution",pill(c.builtin_distribution?"enabled":"disabled")]]));
    for(const scope of ["internal","external"]){
      p.append(el("h3",{},t(scope)),table(["repo_id","distribution","release","endpoint","fingerprints","hosts"],
        c.policies.filter(x=>x.visibility===scope).map(x=>[x.repository_id,x.distribution,x.release,x.origin,
          (x.fingerprints||[]).join(", "),(x.host_keys||[]).join(", ")||t("all")])));
    }
  }catch(e){p.append(el("p",{class:"notice warning"},e.message));}
  return p;
}
async function notificationConfiguration(){
  const p=panel("configuration",el("p",{class:"form-hint"},t("config_note")),
    button("notification_config",()=>showModal("notification_config",notificationTemplate()),""));
  try{
    const channels=await api("/configuration/notifications");
    p.append(el("p",{class:"form-hint"},t("notification_file")),
      table(["channel_id","type","language","events","hosts","include_existing"],channels.map(c=>[
        c.id,t(c.type),c.language,(c.events||[]).map(t).join(", "),(c.host_keys||[]).join(", ")||t("all"),
        pill(c.include_existing?"enabled":"disabled")])));
  }catch(e){p.append(el("p",{class:"notice warning"},e.message));}
  return p;
}
function eventTable(rows,compact=false){
  return table(compact?["time","kind","cve"]:["time","host_key","kind","cve","delivery","detail"],rows.map(e=>{
    const cve=link(e.cve,()=>showModal(e.cve,el("div",{},kv([["host_key",e.host_key],["kind",pill(e.kind)],["time",date(e.created_at)]]),technical(e))));
    return compact?[date(e.created_at),pill(e.kind),cve]:[date(e.created_at),e.host_key,pill(e.kind),cve,
      el("div",{},(e.deliveries||[]).map(d=>el("p",{},d.channel_id," ",pill(d.status)," · "+number(d.attempts)))),
      button("detail",()=>showModal(e.cve,technical(e)))];
  }));
}
async function notifications(params){
  const offset=params.offset||0,rows=await api(query("/notifications",{limit:LIMIT,offset,host_key:params.host_key}));
  const filter=el("form",{class:"toolbar"},field("host_key","host_filter",params.host_key||"",{maxlength:128}),el("button",{type:"submit"},t("filter")));
  filter.addEventListener("submit",e=>{e.preventDefault();go("notifications",{host_key:val(filter,"host_key"),offset:0});});
  const content=panel(null,filter,eventTable(rows));pager(content,offset,LIMIT,rows.length,o=>go("notifications",{...params,offset:o}));
  return el("div",{},content,admin()?await notificationConfiguration():null);
}
const roles=["admin","operator","viewer"].map(x=>[x,x]);
function userForm(user=null){
  showModal(user?"edit_user":"add_user",formBox([
    field("username","username",user?.username,{required:true,readOnly:Boolean(user),maxlength:64,pattern:"[A-Za-z0-9][A-Za-z0-9_.\\-]{0,63}"}),
    field("role","role",user?.role||"viewer",{options:roles}),
    field("password",user?"optional_password":"password","",{type:"password",autocomplete:"new-password",required:!user,minlength:12,maxlength:256,wide:true}),
    user?field("enabled","enabled",user.enabled,{type:"checkbox"}):null
  ],async f=>{
    const username=val(f,"username"),password=val(f,"password"),body={role:val(f,"role")};
    if(user){body.enabled=checked(f,"enabled");if(password)body.password=password;}
    else{body.username=username;body.password=password;}
    await api(user?"/users/"+segment(username):"/users",{method:user?"PATCH":"POST",body});
    f.reset();closeModal();
    if(user?.username===state.user?.username){signedOut(t("session_expired"));return;}
    await render();notify(t("saved"));
  },"password_hint"));
}
async function users(params){
  const offset=params.offset||0,rows=await api(query("/users",{limit:LIMIT,offset}));
  const content=panel(null,table(["username","role","enabled","time","actions"],rows.map(u=>[
    u.username,t(u.role),pill(u.enabled?"enabled":"disabled"),date(u.created_at),button("edit_user",()=>userForm(u))])));
  pager(content,offset,LIMIT,rows.length,o=>go("users",{offset:o}));return content;
}
async function audit(params){
  const offset=params.offset||0,rows=await api(query("/audit",{limit:LIMIT,offset}));
  const content=panel(null,table(["time","actor","action","target"],rows.map(r=>[date(r.created_at),r.actor,r.action,r.target])));
  pager(content,offset,LIMIT,rows.length,o=>go("audit",{offset:o}));return content;
}
async function account(){
  return panel("account",state.user.must_change_password?el("p",{class:"notice warning"},t("initial_password")):null,kv([["username",state.user.username],["role",t(state.user.role)]]),
    formBox([field("old_password","old_password","",{type:"password",required:true,autocomplete:"current-password",maxlength:256}),
      field("new_password","new_password","",{type:"password",required:true,minlength:12,maxlength:256,autocomplete:"new-password"}),
      field("password_confirm","password_confirm","",{type:"password",required:true,minlength:12,maxlength:256,autocomplete:"new-password"})],
      async f=>{
        const old=val(f,"old_password"),next=val(f,"new_password");
        if([...next].length<12||[...next].length>256)throw new Error(t("password_length"));
        if(next==="Administrator")throw new Error(t("password_default"));
        if(next===old)throw new Error(t("password_unchanged"));
        if(next!==val(f,"password_confirm"))throw new Error(t("password_mismatch"));
        await api("/auth/password",{method:"POST",body:{old_password:old,new_password:next}});
        f.reset();signedOut(t("password_changed"));},"password_hint","change_password"));
}
$("login-form").addEventListener("submit",async e=>{
  e.preventDefault();const f=e.currentTarget,b=f.querySelector("[type=submit]"),gen=++loginGeneration;
  b.disabled=true;$("login-error").textContent="";
  try{
    const session=await api("/auth/login",{method:"POST",anonymous:true,body:{username:val(f,"username"),password:val(f,"password")}});
    if(gen!==loginGeneration)return;
    state.token=session.access_token;state.user=await api("/auth/me");
    if(gen!==loginGeneration)return;
    f.reset();$("login").hidden=true;$("workspace").hidden=false;$("logout").hidden=false;
    $("identity").hidden=false;$("identity").textContent=state.user.username+" · "+t(state.user.role);go("dashboard");
  }catch(e){if(gen===loginGeneration){state.token=null;state.user=null;$("login-error").textContent=e.message;f.elements.password.value="";}}
  finally{b.disabled=false;}
});
$("logout").addEventListener("click",async()=>{
  $("logout").disabled=true;
  try {await api("/auth/logout",{method:"POST"});signedOut();}
  catch(e){if(state.token)signedOut(e.message);}
  finally{$("logout").disabled=false;}
});
$("language").addEventListener("change",e=>{
  state.language=e.target.value==="de"?"de":"en";storePreference("language",state.language);closeModal();refreshLanguage();
  if(state.user){$("identity").textContent=state.user.username+" · "+t(state.user.role);notify("");render();}
});
$("theme").addEventListener("click",()=>{state.theme=state.theme==="dark"?"light":"dark";storePreference("theme",state.theme);refreshLanguage();});
$("modal-close").addEventListener("click",closeModal);
$("modal").addEventListener("close",()=>{if(!$("modal").open)$("modal-body").replaceChildren();});
refreshLanguage();
// Enable credentials only after all initialization and handlers succeeded.
// A failed module load leaves the static startup warning visible.
for(const input of $("login-form").querySelectorAll("input,button[type=submit]"))input.disabled=false;
$("login-error").textContent="";
