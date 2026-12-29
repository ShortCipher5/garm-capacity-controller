import React,{useState,useEffect,useRef} from "react";

export function Find(props){
  const [Panel,mount]=useState(null),[failed,fail]=useState(false);
  const button=useRef(null),origin=useRef(null),version=useRef(0);
  useEffect(()=>{
    function key(e){
      if(e.defaultPrevented||e.isComposing||e.repeat||e.shiftKey||e.altKey||!(e.ctrlKey||e.metaKey)||e.key.toLowerCase()!=="k")return;
      if(e.target?.closest?.("dialog,input,textarea,select,[contenteditable],[role=textbox],[role=combobox]"))return;
      e.preventDefault();open();
    }
    function hide(){if(document.hidden){version.current++;mount(null)}}
    window.addEventListener("keydown",key);
    document.addEventListener("visibilitychange",hide);
    return ()=>{version.current++;window.removeEventListener("keydown",key);document.removeEventListener("visibilitychange",hide)}
  },[]);
  function open(){
    origin.current=document.activeElement;
    const current=++version.current;
    fail(false);
    import("./palette.jsx").then(m=>{if(version.current===current&&!document.hidden)mount(()=>m.Palette)},()=>fail(true));
  }
  return <>
    <button type="button" ref={button} onClick={open} aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">{failed?"Retry search":"Search · ⌘ / Ctrl K"}</button>
    {Panel&&<Panel {...props} origin={origin.current} close={restore=>{
      mount(null);
      if(restore)requestAnimationFrame(()=>{(origin.current?.isConnected?origin.current:button.current)?.focus()});
    }}/>}
  </>
}
