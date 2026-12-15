import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@/design/global.css';
import { App } from '@/app/App';
import { createRuntime } from '@/app/runtime';

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');
const container = createRoot(root);
void createRuntime().then((runtime) =>
  container.render(
    <StrictMode>
      <App runtime={runtime} />
    </StrictMode>,
  ),
);
