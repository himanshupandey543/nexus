import {AuditEventDetail} from "@/components/audit-event-detail";
export async function generateMetadata({params}:{params:Promise<{eventId:string}>}){const {eventId}=await params;return{title:`Audit event ${eventId.slice(0,8)}`}}
export default async function Page({params}:{params:Promise<{eventId:string}>}){const {eventId}=await params;return <AuditEventDetail eventId={eventId}/>}
