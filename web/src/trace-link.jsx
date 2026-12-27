import React from "react";
export const TraceContext=React.createContext(null);
export function TraceLink({query}) {
  const open=React.useContext(TraceContext);
  if(!open)return null;
  return <button type="button" onClick={e=>open(query,e.currentTarget)}>View timeline</button>;
}
