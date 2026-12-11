import "@testing-library/jest-dom";

class MockWebSocket {
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((evt: MessageEvent) => void) | null = null;
  close() {}
}

// @ts-expect-error test mock
globalThis.WebSocket = MockWebSocket;

// ResizeObserver mock for Recharts ResponsiveContainer in jsdom
globalThis.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};
