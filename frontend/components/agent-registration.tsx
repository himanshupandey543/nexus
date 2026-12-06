"use client";

import Link from "next/link";
import { FormEvent, useState } from "react";
import { RouteContent } from "@/components/route-content";
import { apiFetch } from "@/lib/api";

export function AgentRegistration() {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  async function create(event: FormEvent) {
    event.preventDefault(); setError(""); setSaved(false);
    try {
      const response = await apiFetch("/api/agents", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, description }) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Agent registration failed");
      setPrivateKey(data.private_key_once); setName(""); setDescription("");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Agent registration failed"); }
  }

  async function copyKey() {
    try { await navigator.clipboard.writeText(privateKey); setSaved(true); }
    catch { setError("Clipboard access failed. Select and copy the key manually."); }
  }

  return <RouteContent title="Register an agent" description="Create an Ed25519 identity for this organization. The private key is returned once; NEXUS does not store it.">
    <form className="form panel" onSubmit={create}>
      <label className="field">Agent name<input required minLength={2} maxLength={120} value={name} onChange={event => setName(event.target.value)} /></label>
      <label className="field">Description<input maxLength={2000} value={description} onChange={event => setDescription(event.target.value)} /></label>
      {error && <div className="notice" role="alert">{error}</div>}
      <button className="button primary">Create agent identity</button>
    </form>
    {privateKey && <section className="panel"><div className="panel-title">One-time private key</div><p className="notice">Save this key in a secure vault now. It cannot be retrieved from NEXUS after you leave this page.</p><label className="field">Ed25519 private key<textarea readOnly rows={7} value={privateKey} /></label><div className="hero-actions"><button className="button primary" onClick={() => void copyKey()}>Copy private key</button>{saved && <span role="status" className="muted">Copied to clipboard.</span>}<Link className="button" href="/app/agents">Agent registry</Link></div></section>}
  </RouteContent>;
}
