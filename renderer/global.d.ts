import type { AthoesApi } from '../desktop/preload';

declare global {
  interface Window {
    athoes: AthoesApi;
  }
}

export {};
