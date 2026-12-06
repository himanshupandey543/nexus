import {SecurityChecksPage} from "@/components/data-pages";
export const metadata={title:"Adversarial policy checks"};
export default function Page(){return <SecurityChecksPage title="Adversarial policy checks" description="Run the implemented, non-destructive policy probes against the active policy engine. This currently covers policy decisions, not sandbox, prompt-injection, or full agent attack scenarios."/>}
