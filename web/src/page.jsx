import React,{useState} from "react";

export function usePage(items,label,scope="",size=40){
 const [cursor,set]=useState({scope,index:0});
 const last=Math.max(0,Math.ceil(items.length/size)-1);
 const index=scope===cursor.scope?Math.min(last,cursor.index):0;
 const start=index*size;
 function move(index){set({scope,index})}
 return [items.slice(start,start+size),last>0?<nav aria-label={label+" pages"}>
  <button className="quiet" type="button" aria-disabled={!index} onClick={()=>index&&move(index-1)}>Previous {label}</button>
  <span role="status">{start+1}–{Math.min(start+size,items.length)} of {items.length}</span>
  <button className="quiet" type="button" aria-disabled={index===last} onClick={()=>index<last&&move(index+1)}>Next {label}</button>
 </nav>:null];
}
