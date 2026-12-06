"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { RouteContent } from "@/components/route-content";
import { apiFetch } from "@/lib/api";

type Agent = { id: string; name: string; status: string };
type Capability = {
  id: string;
  subject_agent_id: string;
  issuer_agent_id: string | null;
  parent_id: string | null;
  actions: string[];
  resources: string[];
  amount_limit_minor: number | null;
  expires_at: string | null;
  revoked: boolean;
};

export function DelegationGraph() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [capabilities, setCapabilities] = useState<Capability[]>([]);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const reload = useCallback(async () => {
    try {
      const [agentResponse, capResponse] = await Promise.all([apiFetch("/api/agents"), apiFetch("/api/capabilities")]);
      if (!agentResponse.ok || !capResponse.ok) throw new Error("Authority graph is unavailable for this organization.");
      const [agentData, capData] = await Promise.all([agentResponse.json(), capResponse.json()]);
      setAgents(agentData); setCapabilities(capData); setError("");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Authority graph could not be loaded"); }
  }, []);
  useEffect(() => { void reload(); }, [reload]);

  const positions = useMemo(() => new Map(agents.map((agent, index) => [agent.id, {
    x: 170 + (index % 3) * 300,
    y: 80 + Math.floor(index / 3) * 190,
  }])), [agents]);
  const rows = Math.max(1, Math.ceil(agents.length / 3));
  const height = 160 + rows * 190;
  const visible = capabilities.filter(cap => !selected || cap.id === selected || cap.parent_id === selected);

  return <RouteContent title="Authority graph" description="Organization capabilities and delegated authority. Select an edge to focus on one grant and its direct children.">
    <div className="hero-actions"><Link className="button" href="/app/delegations">Capability register</Link><button className="button" onClick={() => setSelected(null)}>Show all grants</button><button className="button" onClick={() => void reload()}>Refresh graph</button></div>
    {error && <div className="notice" role="alert">{error}</div>}
    {!agents.length && !error ? <p className="muted">Loading authority graph…</p> : !agents.length ? <div className="panel"><div className="empty"><strong>No agents to map.</strong>Register an agent and issue its first capability to see delegated authority.</div></div> : <>
      {!capabilities.length && <div className="notice">No capabilities exist. Agents have no gateway authority until an operator issues a capability.</div>}
      <div className="authority-graph-wrap" role="region" aria-label="Scrollable agent delegation graph" tabIndex={0}>
        <div className="authority-graph" style={{ minHeight: height }}>
          <svg className="authority-edges" width="1070" height={height} aria-hidden="true">
            {visible.map(cap => {
              const target = positions.get(cap.subject_agent_id);
              const source = cap.issuer_agent_id ? positions.get(cap.issuer_agent_id) : null;
              if (!target) return null;
              const x1 = source?.x ?? 30;
              const y1 = source?.y ?? Math.max(28, target.y - 60);
              const x2 = target.x;
              const y2 = target.y;
              return <g key={cap.id} className={cap.revoked ? "edge-revoked" : ""}>
                <path d={`M ${x1 + (source ? 105 : 0)} ${y1 + 40} C ${x1 + 150} ${y1 + 40}, ${x2 - 80} ${y2 + 40}, ${x2} ${y2 + 40}`} />
                <foreignObject x={(x1 + x2) / 2 + 40} y={(y1 + y2) / 2 + 18} width="140" height="35">
                  <button className="authority-edge-label" onClick={() => setSelected(cap.id)} aria-label={`Capability ${cap.id}, ${cap.revoked ? "revoked" : "active"}`}>
                    {cap.parent_id ? "DELEGATED" : "ROOT GRANT"} · {cap.revoked ? "REVOKED" : "ACTIVE"}
                  </button>
                </foreignObject>
              </g>;
            })}
          </svg>
          <div className="authority-origin"><b>ORGANIZATION</b><span>Root authority issuer</span></div>
          {agents.map((agent, index) => {
            const point = positions.get(agent.id)!;
            const targetCaps = capabilities.filter(cap => cap.subject_agent_id === agent.id);
            return <article key={agent.id} className="authority-agent" style={{ left: point.x, top: point.y }}>
              <Link href={`/app/agents/${agent.id}`}><b>{agent.name}</b></Link>
              <span className={`authority-status ${agent.status === "active" ? "" : "is-revoked"}`}>{agent.status.toUpperCase()}</span>
              <small>{targetCaps.length} capability grant{targetCaps.length === 1 ? "" : "s"}</small>
              <div className="authority-actions">{targetCaps.flatMap(cap => cap.actions).filter((value, i, all) => all.indexOf(value) === i).slice(0, 4).map(action => <span key={`${agent.id}-${action}`}>{action}</span>)}</div>
              {index === 0 && !targetCaps.length && <small>No authority granted</small>}
            </article>;
          })}
        </div>
      </div>
      {selected && <section className="panel"><div className="panel-title">Focused grant</div>{capabilities.filter(cap => cap.id === selected || cap.parent_id === selected).map(cap => <p key={cap.id}><span className="mono">{cap.id}</span> · {cap.actions.join(", ")} · {cap.resources.join(", ")} · {cap.amount_limit_minor ?? "no amount cap"}{cap.expires_at ? ` · expires ${new Date(cap.expires_at).toLocaleString()}` : ""}</p>)}</section>}
      <p className="muted">The graph shows grants issued by NEXUS. A signed root or delegated capability remains subject to gateway validation and policy checks.</p>
    </>}
  </RouteContent>;
}
