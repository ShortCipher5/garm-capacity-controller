import React, {createContext, useContext, useState} from "react";
import {jobKey} from "./shift.js";

const Review = createContext(null);
export const useWorkflowReview = () => useContext(Review);

// Keep the selected identity outside the polling results. Resolve all job
// fields again on each observation. A DOM reference is only a focus target.
export function WorkflowReview({revision, children}) {
  const [selected, select] = useState(null);
  function investigate(job, origin) {
    select({key:JSON.stringify(jobKey(job)), revision, origin});
  }
  return <Review.Provider value={{selected, investigate, clear:()=>select(null)}}>
    {children}
  </Review.Provider>;
}

export function ReviewReturn() {
  const review = useWorkflowReview();
  if (!review?.selected) return null;
  return <a className="review-return" href="#workflow-review-heading" onClick={()=>{
    const panel = document.getElementById("workflow-review");
    if (panel instanceof HTMLDetailsElement) panel.open = true;
  }}>Return to workflow review</a>;
}
