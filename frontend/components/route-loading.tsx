const labels={
  overview:["NEXUS / OVERVIEW","Loading organization records"], agents:["IDENTITY / REGISTRY","Checking registered agents"],
  delegations:["AUTHORITY / DELEGATION","Mapping scoped permissions"], policies:["POLICY / EVALUATION","Resolving active policy rules"],
  tasks:["WORK QUEUE / TASKS","Loading task records"], executions:["EXECUTION / MONITORING","Loading execution history"],
  approvals:["HUMAN AUTHORITY / INBOX","Checking approval requests"], transactions:["LEDGER / TRANSACTIONS","Loading simulated ledger entries"],
  wallets:["LEDGER / WALLETS","Loading simulated balances"], memory:["MEMORY / PERMISSIONS","Checking accessible memory"],
  audit:["FLIGHT RECORDER / AUDIT","Reconstructing linked events"], security:["SECURITY / POSTURE","Loading security checks"],
  credentials:["IDENTITY / CREDENTIALS","Checking credential status"], settings:["ORGANIZATION / SETTINGS","Loading workspace settings"],
  attackLab:["SECURITY / ATTACK LAB","Preparing adversarial checks"],
} as const;
type Kind=keyof typeof labels;
export function RouteLoading({kind}:{kind:Kind}){const [eyebrow,message]=labels[kind];return <main className={`content route-loading loading-${kind}`} aria-busy="true" aria-live="polite"><div className="eyebrow">{eyebrow}</div><h1 className="loading-heading">{message}<span className="loading-dots" aria-hidden="true">…</span></h1><p className="sr-only">{message}</p><div className="loading-metrics">{[1,2,3].map(x=><div className="loading-metric" key={x}><i/><b/><small/></div>)}</div><div className="panel loading-panel"><div className="loading-visual" aria-hidden="true">{[1,2,3,4,5].map(x=><i key={x}/>)}</div><div className="loading-lines" aria-hidden="true">{[1,2,3,4].map(x=><i key={x}/>)}</div></div></main>}
