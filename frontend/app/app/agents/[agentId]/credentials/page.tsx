import {AgentCredentials} from "@/components/agent-credentials";
export async function generateMetadata({params}:{params:Promise<{agentId:string}>}){const {agentId}=await params;return{title:`Credentials · ${agentId.slice(0,8)}`}}
export default async function Page({params}:{params:Promise<{agentId:string}>}){const {agentId}=await params;return <AgentCredentials agentId={agentId}/>}
