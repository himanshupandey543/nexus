"use client";

import Link from "next/link";
import { Bell, Check } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { API, apiFetch } from "@/lib/api";

type Notification = {
  id: string;
  event_id: string;
  event_type: string;
  title: string;
  summary: string;
  severity: string;
  created_at: string;
  read_at: string | null;
};

export function NotificationCenter({ enabled }: { enabled: boolean }) {
  const [items, setItems] = useState<Notification[]>([]);
  const [unread, setUnread] = useState(0);
  const [open, setOpen] = useState(false);
  const [connected, setConnected] = useState(false);

  const refresh = useCallback(async () => {
    const response = await apiFetch("/api/notifications");
    if (!response.ok) return;
    const data = await response.json();
    setItems(data.items);
    setUnread(data.unread_count);
  }, []);

  useEffect(() => { if (enabled) void refresh(); }, [enabled, refresh]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;
    const connect = () => {
      if (stopped || !enabled) return;
      const target = new URL("/api/notifications/stream", API || window.location.origin);
      target.protocol = target.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(target);
      socket.onopen = () => setConnected(true);
      socket.onmessage = () => { void refresh(); };
      socket.onclose = () => {
        setConnected(false);
        if (!stopped) retry = setTimeout(connect, 2500);
      };
      socket.onerror = () => socket?.close();
    };
    connect();
    return () => {
      stopped = true;
      if (retry) clearTimeout(retry);
      socket?.close();
    };
  }, [enabled, refresh]);

  async function markRead(item: Notification) {
    const response = await apiFetch(`/api/notifications/${item.id}/read`, { method: "POST" });
    if (response.ok) await refresh();
  }

  return <div className="notification-center">
    <button className="notification-trigger" aria-label={`Notifications, ${unread} unread`} aria-expanded={open} onClick={() => setOpen(value => !value)}>
      <Bell size={17} />{unread > 0 && <span className="notification-count">{unread > 99 ? "99+" : unread}</span>}
    </button>
    {open && <section className="notification-popover" aria-label="Notifications">
      <div className="notification-heading"><div><b>Notifications</b><span className={`notification-live ${connected ? "is-connected" : ""}`}>{connected ? "LIVE" : "RECONNECTING"}</span></div><button className="notification-close" onClick={() => setOpen(false)} aria-label="Close notifications">×</button></div>
      {!items.length ? <p className="muted notification-empty">No notifications recorded.</p> : <ul>{items.map(item => <li key={item.id} className={item.read_at ? "is-read" : "is-unread"}>
        <div className={`notification-severity severity-${item.severity}`} aria-hidden="true" />
        <div className="notification-body"><Link href={`/app/audit/${item.event_id}`} onClick={() => setOpen(false)}><b>{item.title}</b><span>{item.summary}</span></Link><small>{new Date(item.created_at).toLocaleString()}</small></div>
        {!item.read_at && <button className="notification-read" onClick={() => void markRead(item)} aria-label={`Mark ${item.title} as read`}><Check size={15} /></button>}
      </li>)}</ul>}
      <p className="notification-foot">Persisted, organization-scoped security events.</p>
    </section>}
  </div>;
}
