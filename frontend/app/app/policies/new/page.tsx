import { PolicyStudio } from "@/components/policy-studio";

export const metadata = { title: "Create Policy" };

export default function Page() {
  return <PolicyStudio createOnly />;
}
