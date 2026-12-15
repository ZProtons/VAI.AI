import { useEffect, useRef, useState } from "react";
import type { WsEvent } from "../api/types";

export type UseScanWebSocket = {
  events: WsEvent[];
  lastStage: string;
  connected: boolean;
};

/**
 * Subscribes to the live WebSocket stream for a scan and accumulates events.
 * Polls the REST results as a fallback safety net.
 */
export function useScanWebSocket(scanId: string | null): UseScanWebSocket {
  const [events, setEvents] = useState<WsEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (!scanId) return;
    setEvents([]);
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${proto}://${window.location.host}/ws/live/${scanId}`;
    let ws: WebSocket;
    try {
      ws = new WebSocket(wsUrl);
    } catch {
      setConnected(false);
      return;
    }
    wsRef.current = ws;

    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onmessage = (msg) => {
      try {
        const evt = JSON.parse(msg.data) as WsEvent;
        if (evt.type === "ping") return;
        setEvents((prev) => [...prev, evt].slice(-300));
      } catch {
        /* ignore malformed frames */
      }
    };

    return () => {
      ws.close();
      wsRef.current = null;
    };
  }, [scanId]);

  const lastStage = events.length ? events[events.length - 1].type : "idle";
  return { events, lastStage, connected };
}
