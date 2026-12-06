import type { Metadata } from "next";
import "./globals.css";
export const dynamic="force-dynamic";

export const metadata: Metadata = { title: { default: "NEXUS — Authority for autonomous agents", template: "%s · NEXUS" }, description: "Let agents act. Never let them act without authority." };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) { return <html lang="en"><body>{children}</body></html>; }
