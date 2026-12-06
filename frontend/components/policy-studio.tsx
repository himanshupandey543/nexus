"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import { RouteContent } from "@/components/route-content";
import { apiFetch } from "@/lib/api";

type Policy = {
  id: string;
  name: string;
  description: string;
  action: string;
  resource_prefix: string;
  max_amount_minor: number | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
};

const actions = ["read", "list", "inspect", "transfer", "external_write", "delete"];

export function PolicyStudio({ createOnly = false }: { createOnly?: boolean }) {
  const [policies, setPolicies] = useState<Policy[] | null>(null);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [action, setAction] = useState("transfer");
  const [resourcePrefix, setResourcePrefix] = useState("wallet:");
  const [amount, setAmount] = useState("");
  const router = useRouter();

  async function reload() {
    try {
      const response = await apiFetch("/api/policies");
      if (!response.ok) throw new Error(`Policy service returned ${response.status}`);
      setPolicies(await response.json());
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Policies could not be loaded");
    }
  }

  useEffect(() => { if (!createOnly) void reload(); }, [createOnly]);

  async function create(event: FormEvent) {
    event.preventDefault();
    setError("");
    const response = await apiFetch("/api/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        description,
        action,
        resource_prefix: resourcePrefix,
        max_amount_minor: amount ? Number(amount) : null,
      }),
    });
    const data = await response.json();
    if (!response.ok) {
      setError(data.detail || "Policy could not be created");
      return;
    }
    router.push(`/app/policies/${data.id}`);
  }

  return <RouteContent title={createOnly ? "Create policy" : "Policy studio"} description="Create organization-scoped deny rules. A policy can restrict access; it cannot grant authority or bypass capabilities, approvals, or the gateway.">
    {createOnly && <section className="panel">
      <div className="panel-title">New restrictive rule</div>
      <form className="form" onSubmit={create}>
        <label className="field">Policy name<input required minLength={2} maxLength={120} value={name} onChange={event => setName(event.target.value)} /></label>
        <label className="field">Description<input maxLength={2000} value={description} onChange={event => setDescription(event.target.value)} /></label>
        <label className="field">Action<select value={action} onChange={event => setAction(event.target.value)}>{actions.map(item => <option key={item}>{item}</option>)}</select></label>
        <label className="field">Resource prefix<input required maxLength={240} value={resourcePrefix} onChange={event => setResourcePrefix(event.target.value)} /><span className="muted">Use * to match every resource. Otherwise the rule matches resources beginning with this value.</span></label>
        <label className="field">Optional amount ceiling in minor units<input type="number" min="0" max="100000000" value={amount} onChange={event => setAmount(event.target.value)} /><span className="muted">When set, the rule denies matching requests above this amount.</span></label>
        <button className="button primary">Create draft</button>
      </form>
    </section>}
    {error && <div className="notice" role="alert">{error}</div>}
    {!createOnly && <p><Link className="button primary" href="/app/policies/new">Create policy draft</Link></p>}
    {!createOnly && (!policies ? <p className="muted">Loading policies…</p> : policies.length === 0 ? <div className="panel"><div className="empty"><strong>No organization policies yet.</strong>Create a restrictive draft and test it before activation.</div></div> : <section className="panel table-wrap">
      <table className="table"><thead><tr><th>Policy</th><th>Rule</th><th>Amount ceiling</th><th>Status</th><th>Updated</th></tr></thead><tbody>
        {policies.map(policy => <tr key={policy.id}><td><Link href={`/app/policies/${policy.id}`}>{policy.name}</Link><div className="mono">{policy.id}</div></td><td>{policy.action} · {policy.resource_prefix}</td><td>{policy.max_amount_minor ?? "No amount limit"}</td><td>{policy.enabled ? "Active · deny only" : "Draft / inactive"}</td><td>{new Date(policy.updated_at).toLocaleString()}</td></tr>)}
      </tbody></table>
    </section>)}
  </RouteContent>;
}

export function PolicyDetail({ policyId }: { policyId: string }) {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [resource, setResource] = useState("");
  const [testAmount, setTestAmount] = useState("");
  const [editName, setEditName] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [editAction, setEditAction] = useState("read");
  const [editPrefix, setEditPrefix] = useState("*");
  const [editLimit, setEditLimit] = useState("");
  const [testResult, setTestResult] = useState<{ decision: string; reason_code: string; tested_policy_matches: boolean; simulated: boolean } | null>(null);

  async function reload() {
    const response = await apiFetch(`/api/policies/${policyId}`);
    if (!response.ok) throw new Error(response.status === 404 ? "Policy not found in this organization." : `Policy service returned ${response.status}`);
    const data = await response.json();
    setPolicy(data);
    setEditName(data.name);
    setEditDescription(data.description);
    setEditAction(data.action);
    setEditPrefix(data.resource_prefix);
    setEditLimit(data.max_amount_minor === null ? "" : String(data.max_amount_minor));
    setResource(data.resource_prefix === "*" ? "example:resource" : data.resource_prefix);
  }

  useEffect(() => { void reload().catch(cause => setError(cause instanceof Error ? cause.message : "Policy could not be loaded")); }, [policyId]);

  async function update(fields: Record<string, unknown>) {
    setError(""); setMessage("");
    const response = await apiFetch(`/api/policies/${policyId}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(fields) });
    const data = await response.json();
    if (!response.ok) { setError(data.detail || "Policy could not be updated"); return; }
    setPolicy(data); setMessage(data.enabled ? "Policy activated. Matching gateway requests will be denied." : "Policy updated.");
  }

  async function test(event: FormEvent) {
    event.preventDefault(); setError(""); setMessage(""); setTestResult(null);
    const response = await apiFetch(`/api/policies/${policyId}/test`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: policy?.action, resource, amount_minor: testAmount ? Number(testAmount) : null }) });
    const data = await response.json();
    if (!response.ok) { setError(data.detail || "Policy test failed"); return; }
    setTestResult(data);
  }

  async function saveRule(event: FormEvent) {
    event.preventDefault();
    await update({
      name: editName,
      description: editDescription,
      action: editAction,
      resource_prefix: editPrefix,
      max_amount_minor: editLimit ? Number(editLimit) : null,
    });
  }

  return <RouteContent title={policy?.name || "Policy details"} description="Test a rule against the active deterministic policy engine. Test requests are simulated and are not executed.">
    {error && <div className="notice" role="alert">{error}</div>}{message && <div className="notice" role="status">{message}</div>}
    {!policy ? !error && <p className="muted">Loading policy…</p> : <>
      <div className="panel"><div className="panel-title">Organization deny rule · {policy.enabled ? "Active" : "Draft / inactive"}</div><form className="form" onSubmit={saveRule}>
        <label className="field">Name<input required minLength={2} maxLength={120} disabled={policy.enabled} value={editName} onChange={event => setEditName(event.target.value)} /></label>
        <label className="field">Description<input maxLength={2000} disabled={policy.enabled} value={editDescription} onChange={event => setEditDescription(event.target.value)} /></label>
        <label className="field">Action<select disabled={policy.enabled} value={editAction} onChange={event => setEditAction(event.target.value)}>{actions.map(item => <option key={item}>{item}</option>)}</select></label>
        <label className="field">Resource prefix<input required maxLength={240} disabled={policy.enabled} value={editPrefix} onChange={event => setEditPrefix(event.target.value)} /></label>
        <label className="field">Amount ceiling in minor units<input type="number" min="0" max="100000000" disabled={policy.enabled} value={editLimit} onChange={event => setEditLimit(event.target.value)} /></label>
        {!policy.enabled && <button className="button">Save draft rule</button>}
      </form><p>Status: <b>{policy.enabled ? "Active · denies matching requests" : "Inactive · no effect on decisions"}</b></p>
        {!policy.enabled && <button className="button primary" onClick={() => void update({ enabled: true })}>Activate deny rule</button>}{policy.enabled && <button className="button" onClick={() => void update({ enabled: false })}>Deactivate rule</button>}
        <Link className="button" href="/app/policies">Back to policies</Link>
      </div>
      <section className="panel"><div className="panel-title">Rule test</div><form className="form" onSubmit={test}>
        <label className="field">Action<input value={policy.action} readOnly /></label><label className="field">Resource<input required value={resource} onChange={event => setResource(event.target.value)} placeholder="wallet:example" /></label><label className="field">Amount in minor units<input type="number" min="0" value={testAmount} onChange={event => setTestAmount(event.target.value)} /></label><button className="button">Test only</button>
      </form>{testResult && <div className="notice" role="status">{testResult.decision} · {testResult.reason_code} · this rule {testResult.tested_policy_matches ? "matches" : "does not match"} · simulated, no operation executed</div>}</section>
    </>}
  </RouteContent>;
}
