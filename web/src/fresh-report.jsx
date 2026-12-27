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
      show(null);
      if(document.hidden)return;
      const c=request=new AbortController();
      fail(false);
      Promise.resolve().then(()=>source.current(path,{}, {signal:c.signal})).then(v=>{
        if(c.signal.aborted)return;
        const ms=Date.parse(v?.valid_until)-Date.now();
        if(v?.version!==1||!(ms>0)||!(Date.parse(v.observed_at)<=Date.now()))throw Error();
        show({scope,v});
        timer=setTimeout(load,Math.min(ms,30000));
      }).catch(()=>{if(!c.signal.aborted)fail(true)});
    }
    load();
    document.addEventListener("visibilitychange",load);
    return ()=>{request?.abort();clearTimeout(timer);document.removeEventListener("visibilitychange",load)};
  },[path,scope,refresh]);
  return [value?.scope===scope?value?.v:null,error,()=>reload(n=>n+1)];
}
