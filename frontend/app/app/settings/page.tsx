import Link from "next/link";
import {RouteContent} from "@/components/route-content";
export const metadata={title:"Workspace settings"};
const sections=[["Profile","/app/settings/profile","View the signed-in account and current organization role."],["Organization","/app/settings/organization","Manage members and role assignments."],["API credentials","/app/settings/api-keys","Review supported agent authentication and credential limits."]];
export default function Page(){return <RouteContent title="Workspace settings" description="Account and organization controls available in this local NEXUS build."><div className="pillar-grid">{sections.map(([title,href,description])=><Link href={href} key={href} className="pillar"><span className="num">SETTINGS</span><h3>{title} ↗</h3><p>{description}</p></Link>)}</div></RouteContent>}
