import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
// 화면 글꼴은 콘솔 정적 파일에 포함 (외부 Google Fonts 요청 없음 — 폐쇄망·CSP 대응)
import '@fontsource/chakra-petch/latin-400.css';
import '@fontsource/chakra-petch/latin-600.css';
import '@fontsource/chakra-petch/latin-700.css';
import '@fontsource/jetbrains-mono/latin-400.css';
import '@fontsource/jetbrains-mono/latin-600.css';
import './index.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);