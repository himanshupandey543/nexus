import {TaskDetail} from "@/components/task-detail";
export async function generateMetadata({params}:{params:Promise<{taskId:string}>}){const {taskId}=await params;return{title:`Task ${taskId.slice(0,8)}`}}
export default async function Page({params}:{params:Promise<{taskId:string}>}){const {taskId}=await params;return <TaskDetail taskId={taskId}/>}
