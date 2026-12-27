import {useEffect,useRef,useState} from "react";

export function useFreshReport(read,path,scope){
  const source=useRef(read);
  source.current=read;
  const [value,show]=useState(null),[error,fail]=useState(false),[refresh,reload]=useState(0);
  useEffect(()=>{
    let timer,request;
    function load(){
      clearTimeout(timer);
      request?.abort();
      if(document.hidden){show(null);return}
      const c=request=new AbortController();
      fail(false);
      Promise.resolve().then(()=>source.current(path,{}, {signal:c.signal})).then(v=>{
        if(c.signal.aborted)return;
        const ms=Date.parse(v?.valid_until)-Date.now();
        if(v?.version!==1||!(ms>0)||!(Date.parse(v.observed_at)<=Date.now()))throw Error();
        show({scope,v});
        timer=setTimeout(load,Math.max(1000,Math.min(ms*0.8,30000)));
      }).catch(()=>{if(!c.signal.aborted){show(null);fail(true)}});
    }
    load();
    document.addEventListener("visibilitychange",load);
    return ()=>{request?.abort();clearTimeout(timer);document.removeEventListener("visibilitychange",load)};
  },[path,scope,refresh]);
  useEffect(()=>{
    if(!value)return;
    const expiry=setTimeout(()=>show(current=>current===value?null:current),Math.max(0,Date.parse(value.v.valid_until)-Date.now()));
    return ()=>clearTimeout(expiry);
  },[value]);
  return [value?.scope===scope&&Date.parse(value.v.valid_until)>Date.now()?value?.v:null,error,()=>reload(n=>n+1)];
}
