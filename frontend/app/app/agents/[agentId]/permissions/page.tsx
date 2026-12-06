import { AgentPermissions } from "@/components/agent-permissions";

export async function generateMetadata({ params }: { params: Promise<{ agentId: string }> }) {
  const { agentId } = await params;
  return { title: `Permissions ${agentId.slice(0, 8)}` };
}

export default async function Page({ params }: { params: Promise<{ agentId: string }> }) {
  const { agentId } = await params;
  return <AgentPermissions agentId={agentId} />;
}
