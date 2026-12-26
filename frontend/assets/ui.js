import {strings} from "./i18n.js";

function preference(key, fallback) {
  try { return localStorage.getItem("patchbeacon."+key) || fallback; } catch { return fallback; }
}
export function storePreference(key,value) {
  if (!["language","theme"].includes(key)) return;
  try { localStorage.setItem("patchbeacon."+key,value); } catch { /* optional */ }
}
export const state = {
  language: preference("language","en")==="de"?"de":"en",
  theme: preference("theme","dark")==="light"?"light":"dark",
  token:null, user:null, page:"dashboard", params:{}, generation:0
};
export const $=id=>document.getElementById(id);
export function t(key) { return Object.hasOwn(strings,key)?strings[key][state.language==="de"?1:0]:String(key??"—"); }
export const dash=v=>v===null||v===undefined||v===""?"—":String(v);
export function date(v) {
  if (!v) return "—";
  const d=new Date(v);
  return Number.isNaN(d.getTime())?String(v):new Intl.DateTimeFormat(state.language==="de"?"de-DE":"en-GB",
    {dateStyle:"medium",timeStyle:"short"}).format(d);
}
export function number(v) { return v==null?"—":new Intl.NumberFormat(state.language==="de"?"de-DE":"en-GB").format(v); }
export function el(tag,props={},...children) {
  const node=document.createElement(tag);
  for (const [k,v] of Object.entries(props)) {
    if (v===null||v===undefined||v===false) continue;
    if (k==="class") node.className=v;
    else if (k==="text") node.textContent=String(v);
    else if (k.startsWith("on") && typeof v==="function") node.addEventListener(k.slice(2),v);
    else if (k==="checked"||k==="disabled"||k==="required"||k==="readOnly") node[k]=Boolean(v);
    else if (k==="value") node.value=v;
    else node.setAttribute(k,String(v));
  }
  function append(c) {
    if (Array.isArray(c)) c.forEach(append);
    else if (c instanceof Node) node.append(c);
    else if (c!==null&&c!==undefined&&c!==false) node.append(document.createTextNode(String(c)));
  }
  children.forEach(append);
  return node;
}
export function button(label,fn,kind="secondary",disabled=false) {
  return el("button",{type:"button",class:kind,disabled,onclick:async event=>{
    const b=event.currentTarget; b.disabled=true;
    try { await fn(); } catch(e) { notify(e.message,"error"); }
    finally { if (b.isConnected) b.disabled=disabled; }
  }},t(label));
}
export function notify(message,kind="") {
  const n=$("notice"); n.className=message?"notice "+kind:""; n.textContent=message||"";
}
export class ApiError extends Error {
  constructor(status,code) {
    const passwordCodes=["password_length","password_default","password_unchanged","password_invalid"];
    const key=passwordCodes.includes(code)&&[400,422].includes(status)?code:{400:"error_invalid",401:"error_auth",403:"error_forbidden",404:"error_missing",409:"error_conflict",413:"error_invalid",422:"error_invalid",429:"error_limit"}[status]||"error_generic";
    super(t(key)+" ("+status+")"); this.status=status;
  }
}
let onExpired=()=>{};
export function setExpiryHandler(fn){onExpired=fn;}
export async function api(path,{method="GET",body,anonymous=false}={}) {
  if (!path.startsWith("/") || path.startsWith("//")) throw new Error(t("error_invalid"));
  const token=state.token,headers={Accept:"application/json"};
  if (!anonymous&&token) headers.Authorization="Bearer "+token;
  const options={method,headers,cache:"no-store",credentials:"omit",redirect:"error",signal:AbortSignal.timeout(30000)};
  if (method!=="GET") { headers["Content-Type"]="application/json"; options.body=JSON.stringify(body??{}); }
  let response;
  try { response=await fetch("/api/v1"+path,options); }
  catch { throw new Error(t("error_network")); }
  if (!response.ok) {
    if (response.status===401&&!anonymous&&token&&state.token===token) onExpired();
    let code;
    if ([400,422].includes(response.status)) {
      try { code=(await response.json()).code; } catch { /* use generic error */ }
    }
    throw new ApiError(response.status,code);
  }
  try { return await response.json(); } catch { throw new Error(t("error_generic")); }
}
export function query(path,params={}) {
  const q=new URLSearchParams();
  for (const [key,value] of Object.entries(params)) if (value!==null&&value!==undefined&&value!=="") q.set(key,String(value));
  return path+(q.size?"?"+q.toString():"");
}
export function segment(value){return encodeURIComponent(String(value));}
export function pill(value) {
  if (value===undefined||value===null||value==="") return el("span",{class:"muted"},"—");
  const kind=["NO_FIX_AVAILABLE","WILL_NOT_FIX","manual_trust_untrusted","VULNERABLE","FAILED","REJECTED","DIFFERENCE_OR_UNREADABLE"].includes(value)?"bad":
    ["FIX_REQUIRES_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO","UBUNTU_ESM_APPS","UBUNTU_ESM_INFRA","UBUNTU_PRO","UBUNTU_PRO_FIPS","UBUNTU_PRO_REALTIME","VENDOR_INVESTIGATING","FIX_DEFERRED","FIX_IN_PROGRESS","VENDOR_STATUS_UNCLEAR","FIX_VERSION_IN_TRUSTED_CACHE","FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE","FIX_NEEDED","VERSION_UNDETERMINED","PARTIAL","UNKNOWN","PENDING","NOT_CHECKED","NOT_VERIFIED","NOT_OBSERVED","ABANDONED","CHECK_ERROR"].includes(value)?"warn":
    ["manual_trust_trusted","FIX_MET","PATCHED","NOT_AFFECTED","COMPLETED","OK_WITH_LIMITATIONS","DELIVERED","VERIFIED","FETCHED","AVAILABLE","VERIFIED_PACKAGE_AVAILABLE","NO_DIFFERENCES_REPORTED","enabled"].includes(value)?"good":
    ["RUNNING","queued"].includes(value)?"info":"";
  return el("span",{class:"pill "+kind,title:String(value)},t(value));
}
export function table(headers,rows) {
  if (!rows.length) return el("div",{class:"empty"},t("empty"));
  return el("div",{class:"table-wrap",tabindex:"0"},el("table",{},
    el("thead",{},el("tr",{},headers.map(k=>el("th",{scope:"col"},t(k))))),
    el("tbody",{},rows.map(row=>el("tr",{},row.map(cell=>el("td",{},cell??"—")))))));
}
export function panel(title,...content){return el("section",{class:"panel"},title?el("h2",{},t(title)):null,content);}
export function technical(value,title="raw"){
  return el("details",{},el("summary",{},t(title)),el("pre",{},JSON.stringify(value,null,2)));
}
export function kv(pairs){
  return el("dl",{class:"kv"},pairs.flatMap(([label,value])=>[el("dt",{},t(label)),el("dd",{},value??"—")]));
}
export function field(name,label,value="",opts={}){
  const props={name,"aria-label":t(label),required:opts.required??false,disabled:opts.disabled??false,
    autocomplete:opts.autocomplete??"off",type:opts.type??"text",min:opts.min,max:opts.max,
    minlength:opts.minlength,maxlength:opts.maxlength,pattern:opts.pattern,readOnly:opts.readOnly};
  let input;
  if(opts.options) {
    input=el("select",{name,"aria-label":t(label),required:props.required,disabled:props.disabled},
      opts.options.map(item=>el("option",{value:item[0]},t(item[1]))));
    input.value=String(value??"");
  } else {
    input=el("input",props);
    if(opts.type==="checkbox") input.checked=Boolean(value);
    else input.value=value??"";
  }
  return el("label",{class:opts.type==="checkbox"?"check":opts.wide?"wide":""},
    opts.type==="checkbox"?[input,el("span",{},t(label))]:[el("span",{},t(label)),input]);
}
export function val(form,name){return form.elements.namedItem(name)?.value??"";}
export function checked(form,name){return Boolean(form.elements.namedItem(name)?.checked);}
export function optNum(form,name){return val(form,name)===""?null:Number(val(form,name));}
export function formBox(fields,onSubmit,hint="",submit="save"){
  const err=el("p",{class:"error",role:"alert"});
  const form=el("form",{},hint?el("p",{class:"form-hint"},t(hint)):null,
    el("div",{class:"form-grid"},fields),err,
    el("div",{class:"form-actions"},el("button",{type:"submit"},t(submit))));
  form.addEventListener("submit",async e=>{
    e.preventDefault(); const b=form.querySelector("[type=submit]"); b.disabled=true;err.textContent="";
    try {await onSubmit(form);}
    catch(e){err.textContent=e.message;}
    finally {b.disabled=false;}
  });
  return form;
}
export function showModal(title,content){
  const dialog=$("modal");
  $("modal-title").textContent=t(title);$("modal-body").replaceChildren(content);
  if(!dialog.open) dialog.showModal();
}
export function closeModal(){if($("modal").open)$("modal").close();$("modal-body").replaceChildren();}
export function pager(container,offset,limit,count,go){
  container.append(el("div",{class:"pager"},
    el("span",{class:"muted"},t("page")+" "+(Math.floor(offset/limit)+1)),
    button("previous",()=>go(Math.max(0,offset-limit)),"secondary",offset===0),
    button("next",()=>go(offset+limit),"secondary",count<limit)));
}
export function refreshLanguage(){
  document.documentElement.lang=state.language;
  document.documentElement.dataset.theme=state.theme;
  $("language").value=state.language;
  document.querySelectorAll("[data-i18n]").forEach(node=>{node.textContent=t(node.dataset.i18n);});
}
