import { Component, type ErrorInfo, type ReactNode } from "react";

import { Button } from "./Button";

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || "Unexpected rendering failure in AegisGraph UI.",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("AegisGraph ErrorBoundary caught error:", error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-canvas p-6">
          <div className="max-w-md rounded-lg border border-status-unhealthy/40 bg-surface p-6 text-center">
            <h2 className="text-sm font-semibold text-text-primary">
              Application Render Error
            </h2>
            <p className="mt-2 text-xs text-text-secondary">{this.state.message}</p>
            <Button
              variant="primary"
              className="mt-4"
              onClick={() => this.setState({ hasError: false, message: "" })}
            >
              Reload View
            </Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
