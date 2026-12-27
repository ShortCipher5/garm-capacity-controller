import React,{useEffect,useRef,useState} from "react";

// Route boundaries mount once. Moving to another anchor leaves the editor,
// its current selection and its local draft mounted for this session.
export function panel(importer,name,label,targets,bridge=""){
  const matches=id=>targets.some(t=>t.endsWith("*")?id.startsWith(t.slice(0,-1)):t===id);
  const hash=()=>{try{return decodeURIComponent(location.hash.slice(1));}catch{return "";}};
  return function DeferredPanel({activate=false,...props}){
    const [requested,request]=useState(()=>activate||matches(hash()));
    const [Component,ready]=useState(null),[failed,fail]=useState(false);
    const wrapper=useRef(null),intent=useRef(null),focus=useRef(false);
    useEffect(()=>{if(activate)request(true);},[activate]);
    useEffect(()=>{
      if(Component)return;
      const navigate=()=>{if(matches(hash()))request(true);};
      const open=e=>{intent.current={detail:e.detail};request(true);};
      const visible=()=>{const rect=wrapper.current?.getBoundingClientRect();
        if(document.visibilityState==="visible" && rect && rect.top<innerHeight+200 && rect.bottom>=-200)request(true);};
      const observer=typeof IntersectionObserver==="undefined"?null:new IntersectionObserver(entries=>{
        if(document.visibilityState==="visible" && entries.some(e=>e.isIntersecting)) request(true);
      },{rootMargin:"200px"});
      observer?.observe(wrapper.current);
      window.addEventListener("hashchange",navigate);
      document.addEventListener("visibilitychange",visible);
      if(bridge)window.addEventListener(bridge,open);
      navigate();
      return ()=>{
        observer?.disconnect();
        window.removeEventListener("hashchange",navigate);
        document.removeEventListener("visibilitychange",visible);
        if(bridge)window.removeEventListener(bridge,open);
      };
    },[Component]);
    useEffect(()=>{
      if(!requested||failed||Component)return;
      let disposed=false;
      importer().then(m=>{if(!disposed)ready(()=>m[name]);},()=>{if(!disposed)fail(true);});
      return ()=>{disposed=true;};
    },[requested,failed,Component]);
    useEffect(()=>{
      if(!Component)return;
      const target=hash();
      if(matches(target)||focus.current && document.activeElement===document.body){
        const node=document.getElementById(target) && matches(target)?document.getElementById(target):wrapper.current;
        if(node instanceof HTMLDetailsElement)node.open=true;
        if(!node.hasAttribute("tabindex")&&!node.matches("button,input,select,textarea,a,summary"))node.tabIndex=-1;
        node.focus({preventScroll:true});node.scrollIntoView({block:"start"});
        focus.current=false;
      }
      if(intent.current){
        const detail=intent.current.detail;
        intent.current=null;
        window.dispatchEvent(new CustomEvent(bridge,{detail}));
      }
    },[Component]);
    return <div ref={wrapper} className="deferred-panel">{Component?<Component {...props}/>:
      <section className="card" id={targets[0]}>
        {failed&&<p role="alert">{label} could not load. Check connectivity and retry.</p>}
        <button type="button" disabled={requested&&!failed} onClick={()=>{focus.current=true;request(true);fail(false);}}>
          {failed?"Retry ":requested?"Loading… ":"Open "}{label}
        </button>
      </section>}</div>;
  };
}
