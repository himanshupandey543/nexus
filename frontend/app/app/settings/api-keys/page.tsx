import Link from "next/link";
import {RouteContent} from "@/components/route-content";
export const metadata={title:"API credentials"};
export default function Page(){return <RouteContent title="API credentials" description="NEXUS does not issue long-lived human API keys in this build."><div className="panel"><div className="panel-title">Use scoped agent identity instead</div><p>Agents authenticate with an Ed25519 key pair and short-lived signed capabilities. The private key is displayed once at registration or rotation; NEXUS does not store it.</p><p>For human API access, use the authenticated session and CSRF token documented in the API guide.</p><Link className="button" href="/developers">Open API documentation</Link></div></RouteContent>}
