import {ExecutionDetail} from "@/components/execution-detail";
export async function generateMetadata({params}:{params:Promise<{executionId:string}>}){const {executionId}=await params;return{title:`Execution ${executionId.slice(0,8)}`}}
export default async function Page({params}:{params:Promise<{executionId:string}>}){const {executionId}=await params;return <ExecutionDetail executionId={executionId}/>}
