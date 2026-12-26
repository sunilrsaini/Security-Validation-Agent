import { API_BASE_URL, API_WEBSOCKET_BASE_URL } from './api';

export interface NotificationItem {
  id: number | string;
  title: string;
  time: string;
  level: 'critical' | 'warning' | 'info';
  target: string;
  unread?: boolean;
  category?: string;
}

type NotificationListener = (notifications: NotificationItem[]) => void;

class NotificationWebSocketService {
  private ws: WebSocket | null = null;
  private listeners: Set<NotificationListener> = new Set();
  private notifications: NotificationItem[] = [];
  private reconnectTimer: any = null;
  private pingInterval: any = null;
  private isConnected: boolean = false;

  constructor() {
    this.connect();
  }

  public connect(): void {
    if (typeof window === 'undefined') return;

    try {
      const wsUrl = `${API_WEBSOCKET_BASE_URL}/ws/notifications`;
      this.ws = new WebSocket(wsUrl);

      this.ws.onopen = () => {
        this.isConnected = true;
        // Start ping heartbeat
        if (this.pingInterval) clearInterval(this.pingInterval);
        this.pingInterval = setInterval(() => {
          if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.ws.send('ping');
          }
        }, 20000);
      };

      this.ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.type === 'INITIAL_NOTIFICATIONS' || data.type === 'REFRESH_NOTIFICATIONS') {
            if (Array.isArray(data.notifications)) {
              this.notifications = data.notifications;
              this.notifyListeners();
            }
          } else if (data.type === 'NEW_NOTIFICATION') {
            if (data.notification) {
              this.notifications = [data.notification, ...this.notifications];
              this.notifyListeners();
            }
          }
        } catch {
          // non-json or ping/pong message
        }
      };

      this.ws.onclose = () => {
        this.isConnected = false;
        this.cleanup();
        this.scheduleReconnect();
      };

      this.ws.onerror = () => {
        this.isConnected = false;
        // Fallback to REST API
        this.fetchRestFallback();
      };
    } catch {
      this.fetchRestFallback();
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => {
      this.connect();
    }, 5000);
  }

  private cleanup(): void {
    if (this.pingInterval) {
      clearInterval(this.pingInterval);
      this.pingInterval = null;
    }
  }

  public async fetchRestFallback(): Promise<void> {
    try {
      const res = await fetch(`${API_BASE_URL}/notifications`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) {
          this.notifications = data;
          this.notifyListeners();
        }
      }
    } catch {
      // offline
    }
  }

  public subscribe(listener: NotificationListener): () => void {
    this.listeners.add(listener);
    // Immediately emit current cached notifications
    if (this.notifications.length > 0) {
      listener(this.notifications);
    } else {
      this.fetchRestFallback();
    }
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notifyListeners(): void {
    this.listeners.forEach((listener) => {
      try {
        listener([...this.notifications]);
      } catch (e) {
        console.error('[NotificationWs] Listener error:', e);
      }
    });
  }

  public getStatus(): boolean {
    return this.isConnected;
  }

  public async pushNotification(item: Omit<NotificationItem, 'id'> & { id?: string | number }): Promise<void> {
    const fullItem: NotificationItem = {
      id: item.id || `notif-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      title: item.title,
      time: item.time || 'Just now',
      level: item.level || 'info',
      target: item.target || 'SecOps Fleet',
      unread: item.unread !== undefined ? item.unread : true,
      category: item.category || 'GATE_EVALUATION',
    };

    // Prepend locally & alert all active subscribers
    this.notifications = [fullItem, ...this.notifications.filter((n) => n.id !== fullItem.id)];
    this.notifyListeners();

    // Broadcast through backend WebSocket endpoint if available
    try {
      await fetch(`${API_BASE_URL}/notifications/broadcast`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(fullItem),
      });
    } catch {
      // offline or backend unreachable - local state already updated
    }
  }
}

export const notificationWsService = new NotificationWebSocketService();
