import Link from "next/link";
import { ArrowDown, ArrowRight, ArrowUpRight, Check, Fingerprint, GitBranch, LockKeyhole, ScanEye } from "lucide-react";
import { MarketingNav } from "@/components/marketing-nav";

const principles = [
  { icon: Fingerprint, number: "01", title: "Every agent has an identity.", copy: "Cryptographic identity makes every request traceable to the agent that made it." },
  { icon: LockKeyhole, number: "02", title: "Authority stays in bounds.", copy: "Signed capabilities define what an agent can do — and can only get narrower." },
  { icon: ScanEye, number: "03", title: "Every decision has a record.", copy: "Policy, approvals, and outcomes become a verifiable trail from start to finish." },
];

export default function Home() {
  return <>
    <MarketingNav />
    <main>
      <section className="hero hero-refresh">
        <div className="hero-intro">
          <div className="eyebrow"><span className="eyebrow-dot" /> A control plane for autonomous agents</div>
          <h1>Give agents room<br />to work. <span>Keep the<br className="desktop-break" /> boundaries.</span></h1>
          <p className="hero-copy">NEXUS gives every agent a clear identity, carefully scoped authority, and an accountable path to action.</p>
          <div className="hero-actions"><Link className="button primary" href="/app">Explore the console <ArrowUpRight size={16} /></Link><Link className="text-link" href="/infrastructure">How it works <ArrowRight size={15} /></Link></div>
          <div className="hero-note"><span className="hero-note-check"><Check size={12} /></span> Local-first by design <span className="note-divider">·</span> No real funds or external agents</div>
        </div>
        <div className="hero-visual" aria-label="NEXUS evaluates each agent action before it reaches a digital system">
          <div className="visual-topline"><span>REQUEST FLOW</span><span className="visual-live"><i /> LIVE SIMULATION</span></div>
          <div className="visual-orbit orbit-one" /><div className="visual-orbit orbit-two" />
          <svg className="visual-connections" viewBox="0 0 600 420" aria-hidden="true"><path d="M126 111 C198 120 203 198 270 210"/><path d="M474 111 C402 120 397 198 330 210"/><path d="M126 309 C198 300 203 222 270 210"/><path d="M474 309 C402 300 397 222 330 210"/><circle cx="126" cy="111" r="3"/><circle cx="474" cy="111" r="3"/><circle cx="126" cy="309" r="3"/><circle cx="474" cy="309" r="3"/></svg>
          <div className="flow-node flow-agent flow-a"><span className="flow-icon"><Fingerprint size={16}/></span><span><b>Research agent</b><small>Identity verified</small></span><i className="flow-check"><Check size={10}/></i></div>
          <div className="flow-node flow-agent flow-b"><span className="flow-icon"><GitBranch size={16}/></span><span><b>Finance agent</b><small>Capability scoped</small></span><i className="flow-check"><Check size={10}/></i></div>
          <div className="gateway-card"><div className="gateway-emblem"><span>N</span><i /></div><b>NEXUS</b><small>CONTROL PLANE</small><div className="gateway-status"><span/> Policy check passed</div></div>
          <div className="flow-node flow-target flow-c"><span className="target-dot"/><span><b>Knowledge base</b><small>Read access · allowed</small></span></div>
          <div className="flow-node flow-target flow-d"><span className="target-dot target-amber"/><span><b>Payment rail</b><small>Human approval needed</small></span></div>
          <div className="visual-caption"><span>01 / 04</span><span>Identity → policy → outcome</span><ArrowDown size={13}/></div>
        </div>
      </section>

      <section className="trust-strip"><span>BUILT FOR A WORLD WHERE SOFTWARE CAN ACT</span><div><span><Fingerprint size={14}/> Verifiable identity</span><span><LockKeyhole size={14}/> Scoped authority</span><span><ScanEye size={14}/> Accountable action</span></div></section>

      <section className="section section-refresh" id="principles">
        <div className="section-kicker">A thoughtful foundation <span>01 — 03</span></div>
        <div className="section-head"><div><h2>Autonomy deserves<br/>a better foundation.</h2></div><p className="section-copy">Software is learning to act on our behalf. NEXUS provides the missing layer between an agent’s intent and the systems it can reach.</p></div>
        <div className="principle-grid">{principles.map(({ icon: Icon, number, title, copy }) => <article className="principle-card" key={number}><div className="principle-top"><span>{number}</span><Icon size={18} strokeWidth={1.5}/></div><h3>{title}</h3><p>{copy}</p><div className="principle-rule"/></article>)}</div>
      </section>

      <section className="story-section"><div className="story-index"><span>THE NEXUS APPROACH</span><span>02 / 03</span></div><div className="story-content"><div className="eyebrow">A deliberate path to action</div><h2>Intent meets<br/><span>its authority.</span></h2><p>Each request arrives with an identity and a signed capability. Policy checks what’s allowed. Sensitive actions can pause for a person. The outcome is recorded.</p><Link href="/infrastructure" className="text-link">Explore the architecture <ArrowRight size={15}/></Link></div><div className="story-stages"><div className="stage"><span>01</span><b>Identity</b><small>Who is asking?</small><i><Fingerprint size={17}/></i></div><div className="stage-line"><span/></div><div className="stage stage-focus"><span>02</span><b>Authority</b><small>What is permitted?</small><i><LockKeyhole size={17}/></i></div><div className="stage-line"><span/></div><div className="stage"><span>03</span><b>Outcome</b><small>What happened?</small><i><ScanEye size={17}/></i></div></div></section>

      <section className="developer-section"><div><div className="eyebrow">For the people building agents</div><h2>Keep your agent.<br/><span>Add a boundary.</span></h2><p>Start with identity registration and explicit policy checks. The local build exposes a small REST API and a simulated ledger.</p><Link href="/developers" className="text-link">Read the developer guide <ArrowRight size={15}/></Link></div><div className="code-window"><div className="code-chrome"><span><i/><i/><i/></span><small>POLICY / EVALUATE</small><span className="code-method">POST</span></div><pre><code><span className="code-comment">// Check authority before a tool call</span>{"\n"}<span className="code-purple">await</span> nexus.policy.evaluate({"\n"}  agent: <span className="code-green">"research-agent"</span>,{"\n"}  action: <span className="code-green">"read"</span>,{"\n"}  resource: <span className="code-green">"knowledge-base"</span>{"\n"});{"\n\n"}<span className="code-comment">// ALLOW · DENY · REQUIRE_APPROVAL</span></code></pre><div className="code-footer"><span><i/> DECISION RECORDED</span><span>LOCAL PREVIEW</span></div></div></section>

      <section className="closing-section"><div className="closing-orb"/><div className="eyebrow">A considered way forward</div><h2>Build agents that<br/>can be <span>trusted.</span></h2><p>Make every action intentional, bounded, and accountable.</p><Link href="/app" className="button primary">Open the local console <ArrowUpRight size={16}/></Link><small>Prototype environment · No real funds or external agents</small></section>
    </main>
    <footer className="footer footer-refresh"><Link className="brand" href="/"><span className="brand-mark"><i>N</i></span>NEXUS</Link><span>© NEXUS · Trust infrastructure for agents</span><span><Link href="/security">Security</Link><Link href="/developers">Developers</Link><Link href="/privacy">Privacy</Link></span></footer>
  </>;
}
