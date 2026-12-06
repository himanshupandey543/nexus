// Vercel routes /api to the backend service on the same origin. Keep the
// explicit URL override for local setups that run the API on another port.
export const API=process.env.NEXT_PUBLIC_API_URL||"";
function csrfCookie(){if(typeof document==="undefined")return "";return document.cookie.split(";").map(x=>x.trim()).find(x=>x.startsWith("nexus_csrf="))?.slice("nexus_csrf=".length)||""}
export function apiFetch(path:string,init:RequestInit={}){const headers=new Headers(init.headers);const method=(init.method||"GET").toUpperCase();if(!["GET","HEAD","OPTIONS"].includes(method)){const token=csrfCookie();if(token)headers.set("X-CSRF-Token",decodeURIComponent(token))}return fetch(`${API}${path}`,{...init,headers,credentials:"include",cache:init.cache??"no-store"})}
