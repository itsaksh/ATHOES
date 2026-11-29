import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
// Tokens, reset and shared text roles first; component styles resolve
// against them.
import './theme.css';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
