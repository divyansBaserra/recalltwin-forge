import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import './styles.css';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class AppErrorBoundary extends React.Component<React.PropsWithChildren, ErrorBoundaryState> {
  constructor(props: React.PropsWithChildren) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return {
      hasError: true,
      message: error instanceof Error ? error.message : 'Unexpected interface error.',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="rt-shell">
          <div className="rt-card" role="alert">
            <h2 style={{ margin: '0 0 8px', fontSize: 20 }}>RecallTwin encountered a rendering issue</h2>
            <p style={{ margin: '0 0 14px', color: '#515154', fontSize: 13.5 }}>{this.state.message}</p>
            <button
              className="rt-btn rt-btn-primary"
              type="button"
              onClick={() => window.location.reload()}
            >
              Reload RecallTwin
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <AppErrorBoundary>
      <App />
    </AppErrorBoundary>
  </React.StrictMode>,
);
