"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { RouteContent } from "@/components/route-content";
import { apiFetch } from "@/lib/api";

type Permission = {
  id: string;
  subject_agent_id: string;
  parent_id: string | null;
  issuer_agent_id: string | null;
  actions: string[];
  resources: string[];
  amount_limit_minor: number | null;
  expires_at: string | null;
  revoked: boolean;
};

export function AgentPermissions({ agentId }: { agentId: string }) {
  const [items, setItems] = useState<Permission[] | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [canManage, setCanManage] = useState(false);

  const reload = useCallback(async () => {
    try {
      const [agentsResponse, capabilitiesResponse, meResponse] = await Promise.all([
        apiFetch(`/api/agents/${agentId}`),
        apiFetch("/api/capabilities"),
        apiFetch("/api/auth/me"),
      ]);
      if (agentsResponse.status === 404 || capabilitiesResponse.status === 404) throw new Error("Agent not found in this organization.");
      if (!agentsResponse.ok || !capabilitiesResponse.ok || !meResponse.ok) throw new Error("Permissions are unavailable for this session.");
      const [agent, permissions, me] = await Promise.all([agentsResponse.json(), capabilitiesResponse.json(), meResponse.json()]);
      setName(agent.name);
      setItems(permissions.filter((item: Permission) => item.subject_agent_id === agentId));
      setCanManage(["Owner", "Administrator", "Security Analyst"].includes(me.role));
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Permissions could not be loaded");
    }
  }, [agentId]);

  useEffect(() => { void reload(); }, [reload]);

  async function revoke(id: string) {
    const response = await apiFetch(`/api/capabilities/${id}/revoke`, { method: "POST" });
    if (response.ok) void reload();
    else setError("Capability could not be revoked. Check your role and session.");
  }

  return <RouteContent title={name ? `${name} permissions` : "Agent permissions"} description="Capabilities that currently target this agent. Revoking a capability also revokes its delegated descendants.">
    <div className="hero-actions"><Link className="button" href={`/app/agents/${agentId}`}>Agent identity</Link><Link className="button" href="/app/delegations">All delegations</Link><Link className="button" href="/app/delegations/graph">Authority graph</Link></div>
    {error && <div className="notice" role="alert">{error}</div>}
    {!items ? !error && <p className="muted">Loading agent permissions…</p> : items.length === 0 ? <div className="panel"><div className="empty"><strong>No capabilities target this agent.</strong>Issue a scoped root capability from Delegations.</div></div> : <div className="panel table-wrap"><table className="table"><thead><tr><th>Capability</th><th>Issuer / parent</th><th>Actions</th><th>Resources</th><th>Limit</th><th>Expires</th><th>Status</th></tr></thead><tbody>{items.map(item => <tr key={item.id}><td className="mono">{item.id}</td><td>{item.issuer_agent_id ? <Link href={`/app/agents/${item.issuer_agent_id}`}>{item.issuer_agent_id.slice(0, 10)}…</Link> : "Organization root"}<div className="mono">{item.parent_id ? `Parent ${item.parent_id.slice(0, 10)}…` : "Root capability"}</div></td><td>{item.actions.join(", ")}</td><td>{item.resources.join(", ")}</td><td>{item.amount_limit_minor ?? "No amount cap"}</td><td>{item.expires_at ? new Date(item.expires_at).toLocaleString() : "No expiry"}</td><td>{item.revoked ? "Revoked" : canManage ? <button className="button" onClick={() => void revoke(item.id)}>Revoke chain</button> : "Active"}</td></tr>)}</tbody></table></div>}
  </RouteContent>;
}
