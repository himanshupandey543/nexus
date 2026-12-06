import {NextRequest,NextResponse} from "next/server";

export function middleware(request:NextRequest){
  const nonce=btoa(crypto.randomUUID());
  const apiOrigin=process.env.NEXT_PUBLIC_API_URL?new URL(process.env.NEXT_PUBLIC_API_URL).origin:request.nextUrl.origin;
  const websocketOrigin=apiOrigin.replace(/^http:/,"ws:").replace(/^https:/,"wss:");
  const directives=[
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    `style-src-elem 'self' 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "script-src-attr 'none'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self' "+apiOrigin+" "+websocketOrigin,
    "base-uri 'self'",
    "object-src 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(request.nextUrl.protocol==="https:"?["upgrade-insecure-requests"]:[]),
  ];
  const csp=directives.join("; ");
  const headers=new Headers(request.headers);
  headers.set("x-nonce",nonce);
  headers.set("Content-Security-Policy",csp);
  const response=NextResponse.next({request:{headers}});
  response.headers.set("Content-Security-Policy",csp);
  response.headers.set("X-Content-Type-Options","nosniff");
  response.headers.set("X-Frame-Options","DENY");
  response.headers.set("Referrer-Policy","strict-origin-when-cross-origin");
  response.headers.set("Permissions-Policy","camera=(), microphone=(), geolocation=()");
  return response;
}

export const config={runtime:"nodejs",matcher:["/((?!_next/static|_next/image|favicon.ico).*)"]};
