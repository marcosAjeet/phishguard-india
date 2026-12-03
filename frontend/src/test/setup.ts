import '@testing-library/jest-dom';
import { vi } from 'vitest';

const memoryStorage = new Map<string, string>();
const localStorageMock: Storage = {
  get length() {
    return memoryStorage.size;
  },
  clear: () => memoryStorage.clear(),
  getItem: (key: string) => memoryStorage.get(key) ?? null,
  key: (index: number) => Array.from(memoryStorage.keys())[index] ?? null,
  removeItem: (key: string) => {
    memoryStorage.delete(key);
  },
  setItem: (key: string, value: string) => {
    memoryStorage.set(key, String(value));
  },
};

Object.defineProperty(globalThis, 'localStorage', { value: localStorageMock, writable: true });
Object.defineProperty(window, 'localStorage', { value: localStorageMock, writable: true });

if (!window.matchMedia) {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
