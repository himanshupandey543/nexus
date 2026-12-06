import {AgentDetail} from "@/components/agent-detail";
import Link from "next/link";
export async function generateMetadata({params}:{params:Promise<{agentId:string}>}){const {agentId}=await params;return{title:`Agent ${agentId.slice(0,8)}`}}
export default async function Page({params}:{params:Promise<{agentId:string}>}){const {agentId}=await params;return <><AgentDetail agentId={agentId}/><div className="content" style={{paddingTop:0}}><Link className="button" href={`/app/agents/${agentId}/permissions`}>Open agent permissions</Link></div></>}
