import {state,t,el,button,field,val,checked,formBox,notify} from "./ui.js";

const list=value=>value.split(",").map(x=>x.trim()).filter(Boolean);
const quote=value=>JSON.stringify(value);
function entry(section,values){
  return "[["+section+"]]\n"+Object.entries(values).filter(([,v])=>v!==null&&v!==undefined&&v!=="")
    .map(([k,v])=>k+" = "+quote(v)).join("\n")+"\n";
}
function outputBox(filename){
  const output=el("textarea",{rows:13,readOnly:true,"aria-label":"TOML",class:"template-output"});
  const actions=el("div",{class:"actions"},button("copy",async()=>{await navigator.clipboard.writeText(output.value);notify(t("copied"));}),
    button("download",()=>{
      const url=URL.createObjectURL(new Blob([output.value],{type:"text/plain;charset=utf-8"}));
      const a=el("a",{href:url,download:filename});document.body.append(a);a.click();a.remove();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
    }));
  const box=el("div",{hidden:true},output,actions);
  return {box,set(value){output.value=value;box.hidden=false;}};
}
function requireValue(value,pattern){
  if(!pattern.test(value))throw new Error(t("error_invalid"));
  return value;
}
const filePattern=/^\/[A-Za-z0-9_./-]+$/;
const aliasPattern=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
function https(value){
  let u;
  try{u=new URL(value);}catch{throw new Error(t("error_invalid"));}
  if(u.protocol!=="https:"||u.username||u.password||u.search||u.hash)throw new Error(t("error_invalid"));
  return value;
}
export function repositoryTemplate(){
  const output=outputBox("repository-trust-entry.toml");
  const form=formBox([
    field("visibility","visibility","external",{options:[["external","external"],["internal","internal"]]}),
    field("repo_id","repo_id","",{required:true,maxlength:256}),
    field("distribution","distribution","debian",{options:["debian","ubuntu","rhel","rocky","almalinux","fedora","opensuse","sles","arch","manjaro","kali"].map(x=>[x,x])}),
    field("release","release","",{required:true,maxlength:32}),
    field("base_url","base_url","",{required:true,wide:true}),
    field("match_url","match_url","",{required:true,wide:true}),
    field("suite","suite",""),field("component","component",""),field("architecture","architecture",""),
    field("keyring","keyring","",{required:true,wide:true}),
    field("fingerprints","fingerprints","",{required:true,wide:true}),
    field("host_keys","host_filter","",{wide:true}),
    field("max_metadata_age_days","metadata_age",30,{type:"number",min:1,max:3650}),
    field("database","pacman_db",""),
    field("allowed_cidrs","allowed_cidrs","",{wide:true}),
    field("ca_file","ca_file","",{wide:true}),
    field("client_cert","client_cert",""),field("client_key","client_key",""),
    field("auth","auth_mode","none",{options:[["none","none"],["basic","basic"],["bearer","bearer"]]}),
    field("username","username",""),field("password_file","password_file",""),field("token_file","token_file","")
  ],async f=>{
    const visibility=val(f,"visibility"),dist=val(f,"distribution"),keyring=requireValue(val(f,"keyring"),filePattern);
    const pins=list(val(f,"fingerprints")).map(x=>x.toUpperCase());
    if(!pins.length||pins.some(x=>!(/^(?:[A-F0-9]{40}|[A-F0-9]{64})$/.test(x))))throw new Error(t("error_invalid"));
    const policy={distribution:dist,release:val(f,"release"),repository_id:val(f,"repo_id"),
      base_url:https(val(f,"base_url")),match_url:val(f,"match_url"),keyring,fingerprints:pins};
    let match;try{match=new URL(policy.match_url);}catch{throw new Error(t("error_invalid"));}
    if(!["https:","http:"].includes(match.protocol)||match.username||match.password||match.search||match.hash)throw new Error(t("error_invalid"));
    const hosts=list(val(f,"host_keys"));if(hosts.some(x=>!aliasPattern.test(x)))throw new Error(t("error_invalid"));
    if(hosts.length)policy.host_keys=hosts;
    const age=Number(val(f,"max_metadata_age_days"));if(!Number.isInteger(age)||age<1||age>3650)throw new Error(t("error_invalid"));
    policy.max_metadata_age_days=age;
    if(["arch","manjaro"].includes(dist)&&val(f,"database"))policy.database=requireValue(val(f,"database"),aliasPattern);
    if(["debian","ubuntu","kali"].includes(dist)){
      for(const k of ["suite","component","architecture"]){if(!val(f,k))throw new Error(t("error_invalid"));policy[k]=val(f,k);}
    }
    if(visibility==="internal"){
      policy.allowed_cidrs=list(val(f,"allowed_cidrs"));
      if(!policy.allowed_cidrs.length)throw new Error(t("error_invalid"));
      if(val(f,"ca_file"))policy.ca_file=requireValue(val(f,"ca_file"),filePattern);
      if(val(f,"client_cert")||val(f,"client_key")){
        policy.client_cert=requireValue(val(f,"client_cert"),filePattern);
        policy.client_key=requireValue(val(f,"client_key"),filePattern);
      }
      policy.auth=val(f,"auth");
      if(policy.auth==="basic"){
        if(!val(f,"username"))throw new Error(t("error_invalid"));
        policy.username=val(f,"username");policy.password_file=requireValue(val(f,"password_file"),filePattern);
      }else if(policy.auth==="bearer")policy.token_file=requireValue(val(f,"token_file"),filePattern);
    }
    output.set(entry(visibility+"_repositories",policy));
  },"template_note","generate");
  const update=()=>{
    const internal=val(form,"visibility")==="internal",auth=val(form,"auth"),apt=["debian","ubuntu","kali"].includes(val(form,"distribution"));
    for(const k of ["allowed_cidrs","ca_file","client_cert","client_key","auth","username","password_file","token_file","suite","component","architecture","database"]){
      const input=form.elements.namedItem(k);
      const visible=k==="database"?["arch","manjaro"].includes(val(form,"distribution")):["suite","component","architecture"].includes(k)?apt:
        internal&&(!["username","password_file","token_file"].includes(k)||(k==="token_file"?auth==="bearer":auth==="basic"));
      input.closest("label").hidden=!visible;input.disabled=!visible;
    }
  };
  form.addEventListener("change",update);update();
  return el("div",{},el("p",{class:"form-hint"},t("policy_file")),form,output.box);
}
const EVENTS=["CVE_CANDIDATE","VULNERABLE","CSAF_VENDOR_FIX_REPORTED","DISTRO_FIX_REPORTED",
  "REPOSITORY_PACKAGE_VERIFIED","REPOSITORY_FIX_AVAILABLE","PATCHED"];
export function notificationTemplate(){
  const output=outputBox("notification-channel-entry.toml");
  const form=formBox([
    field("id","channel_id","",{required:true,maxlength:128}),
    field("type","type","smtp",{options:[["smtp","smtp"],["webhook","webhook"]]}),
    field("language","language",state.language,{options:[["en","English"],["de","Deutsch"]]}),
    field("host","smtp_host",""),field("port","smtp_port",587,{type:"number",min:1,max:65535}),
    field("tls","TLS","starttls",{options:[["starttls","STARTTLS"],["implicit","Implicit TLS"]]}),
    field("from","from","",{type:"email"}),field("to","to","",{type:"email"}),
    field("username","username",""),field("password_file","password_file",""),
    field("ca_file","ca_file","",{wide:true}),field("url","url","",{wide:true}),
    field("secret_file","secret_file","",{wide:true}),
    field("host_keys","host_filter","",{wide:true}),
    field("include_existing","include_existing",false,{type:"checkbox"}),
    el("div",{class:"wide"},el("h3",{},t("events")),EVENTS.map(k=>field("event_"+k,k,["VULNERABLE","REPOSITORY_FIX_AVAILABLE","PATCHED"].includes(k),{type:"checkbox"})))
  ],async f=>{
    const c={id:requireValue(val(f,"id"),aliasPattern),type:val(f,"type"),language:val(f,"language"),
      include_existing:checked(f,"include_existing"),events:EVENTS.filter(x=>checked(f,"event_"+x)),host_keys:list(val(f,"host_keys"))};
    if(!c.events.length||c.host_keys.some(x=>!aliasPattern.test(x)))throw new Error(t("error_invalid"));
    if(c.type==="smtp"){
      c.host=requireValue(val(f,"host"),/^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$/);
      c.port=Number(val(f,"port"));if(!Number.isInteger(c.port)||c.port<1||c.port>65535)throw new Error(t("error_invalid"));
      c.tls=val(f,"tls");c.from=requireValue(val(f,"from"),/^[^\s@]+@[^\s@]+$/);c.to=requireValue(val(f,"to"),/^[^\s@]+@[^\s@]+$/);
      if(val(f,"username")||val(f,"password_file")){
        if(!val(f,"username"))throw new Error(t("error_invalid"));
        c.username=val(f,"username");c.password_file=requireValue(val(f,"password_file"),filePattern);
      }
      if(val(f,"ca_file"))c.ca_file=requireValue(val(f,"ca_file"),filePattern);
    }else{
      c.url=https(val(f,"url"));if(new URL(c.url).port&&new URL(c.url).port!=="443")throw new Error(t("error_invalid"));
      c.secret_file=requireValue(val(f,"secret_file"),filePattern);
    }
    output.set(entry("channels",c));
  },"template_note","generate");
  function update(){
    const smtp=val(form,"type")==="smtp";
    for(const k of ["host","port","tls","from","to","username","password_file","ca_file","url","secret_file"]){
      const input=form.elements.namedItem(k),visible=["url","secret_file"].includes(k)?!smtp:smtp;
      input.closest("label").hidden=!visible;input.disabled=!visible;
    }
  }
  form.addEventListener("change",update);update();
  return el("div",{},el("p",{class:"form-hint"},t("notification_file")),form,output.box);
}
