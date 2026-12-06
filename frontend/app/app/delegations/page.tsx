import { CapabilitiesPage } from "@/components/data-pages";
import Link from "next/link";
export const metadata={title:"Delegations"};
export default function Page(){return <><CapabilitiesPage/><div className="content" style={{paddingTop:0}}><Link className="button" href="/app/delegations/graph">Open authority graph</Link></div></>}
