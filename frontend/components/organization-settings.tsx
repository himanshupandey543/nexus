"use client";

import { FormEvent, useEffect, useState } from "react";
import { RouteContent } from "@/components/route-content";
import { apiFetch } from "@/lib/api";

type Organization = { organization_id: string; organization_name: string; role: string };

export function OrganizationSettings() {
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    apiFetch("/api/auth/me").then(async response => {
      if (!response.ok) throw new Error("Organization is unavailable for this session");
      const value = await response.json();
      setOrganization(value); setName(value.organization_name);
    }).catch(cause => setError(cause instanceof Error ? cause.message : "Organization could not be loaded"));
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault(); setError(""); setSaved(false);
    const response = await apiFetch("/api/organization", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) });
    const data = await response.json();
    if (!response.ok) { setError(data.detail || "Organization settings could not be saved"); return; }
    if (organization) setOrganization({ ...organization, organization_name: data.name });
    setName(data.name); setSaved(true);
  }

  return <RouteContent title="Organization settings" description="Organization identity and membership controls for this workspace.">
    {error && <div className="notice" role="alert">{error}</div>}
    {!organization ? <p className="muted">Loading organization…</p> : <section className="panel">
      <div className="panel-title">Organization profile</div>
      <p className="muted mono">{organization.organization_id}</p>
      {organization.role === "Owner" ? <form className="form" onSubmit={save}><label className="field">Organization name<input required minLength={2} maxLength={120} value={name} onChange={event => setName(event.target.value)} /></label><button className="button primary">Save organization name</button>{saved && <span role="status" className="muted">Organization name updated.</span>}</form> : <p>Organization name: <b>{organization.organization_name}</b>. Only the Owner can change this value.</p>}
    </section>}
  </RouteContent>;
}
