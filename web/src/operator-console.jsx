import React,{useEffect,useRef,useState} from "react";
import {control,operationID} from "./control.js";

export function OperatorConsole({title,path,children}){
  const token=useRef(null),pending=useRef(null);
  const [result,set]=useState(null),[message,status]=useState(""),[busy,wait]=useState(false);
  function reset(){
    pending.current?.abort();set(null);wait(false);status("");
  }
  function disconnect(){reset();token.current.value=""}
  useEffect(()=>{
    const hide=()=>{if(document.hidden)disconnect()};
    document.addEventListener("visibilitychange",hide);
    return ()=>{pending.current?.abort();document.removeEventListener("visibilitychange",hide)};
  },[]);
  async function run(action){
    const c=pending.current=new AbortController();
    const body=action&&{generation:result.view.generation,operation:operationID(),...action};
    wait(true);status("");
    try{
      const v=await control(path,token.current.value,body,c.signal);
      if(!c.signal.aborted){set(v);status("Read at "+new Date().toLocaleTimeString())}
    }catch{
      if(!c.signal.aborted){
        set(null);
        status(body?"No confirmation. Check current authority and history for operation "+body.operation+" before retrying.":"Unavailable. Verify your certificate, management access and writer status.");
      }
    }finally{if(pending.current===c)wait(false)}
  }
  return <main className="card"><h1>{title}</h1><a href="/">Operator sign-in</a>
    <label>Management token with enrolled operator certificate<input ref={token} type="password" autoComplete="off" onChange={reset}/></label>
    <button disabled={busy} onClick={()=>run()}>Refresh from writer</button>
    <button onClick={disconnect}>Disconnect</button>
    <p role="status">{message}</p>
    {result&&<fieldset disabled={busy}><legend>Generation {result.view.generation}</legend>{children(result,run)}</fieldset>}
  </main>
}
