import React from "react";

export function CommissioningHandoff({ fleet, repository = false }) {
  const title = repository ? "Prepare a repository" : "Prepare a server";
  let destination;
  if (fleet?.commissioning_origin) {
    try {
      const url = new URL(fleet.commissioning_origin);
      if (url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash &&
          url.pathname === "/" && url.origin !== window.location.origin) {
        url.hash = repository ? "github-repository-catalog" : "ssh-target-registration";
        destination = url.href;
      }
    } catch { /* The text below also works without a configured address. */ }
  }
  return <details className="card" aria-label={title}>
    <summary>{title}</summary>
    {repository && <p>In the commissioning console, use Repository catalog to review selected GitHub App repositories. If absent, ask the gateway administrator to configure admin.github_repository_catalog and --allow-github-repository-catalog for authorized readers.</p>}
    <p>{repository
      ? "Register the disposable or approved repository in stock GARM and retain its registration ID. In the commissioning console, open Servers, inspect the configured setup target and select Stock GARM repository handoff. Verify the GitHub identity, registration and disabled pool."
      : "In the commissioning console, open Servers, inspect the configured setup target and verify its connector. Continue to server discovery and disabled host enrollment. After an interruption, verify the original setup receipt before continuing."}</p>
    <p>The commissioning console uses its own read and management credentials. The active writer accepts only its enrolled host and pool scopes.</p>
    {destination
      ? <a href={destination} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">Open commissioning console</a>
      : <p>Use your installation’s private commissioning gateway address.</p>}
  </details>;
}
