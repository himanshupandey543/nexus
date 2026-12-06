import { PolicyDetail } from "@/components/policy-studio";

export async function generateMetadata({ params }: { params: Promise<{ policyId: string }> }) {
  const { policyId } = await params;
  return { title: `Policy ${policyId.slice(0, 8)}` };
}

export default async function Page({ params }: { params: Promise<{ policyId: string }> }) {
  const { policyId } = await params;
  return <PolicyDetail policyId={policyId} />;
}
