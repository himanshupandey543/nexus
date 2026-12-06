import Link from "next/link";
import { MarketingNav } from "@/components/marketing-nav";
export const metadata={title:"Authority not granted"};export default function Forbidden(){return <><MarketingNav/><main className="content" style={{paddingTop:90}}><div className="eyebrow">403 / AUTHORITY CHECK</div><h1 style={{font:"500 clamp(42px,7vw,76px) var(--display)",letterSpacing:"-.06em"}}>AUTHORITY NOT GRANTED.</h1><p className="muted">The current identity does not have the required permission to continue.</p><Link href="/app" className="button">Return to dashboard</Link></main></>}
