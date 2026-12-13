import { Lock } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";

import { BrandMark, Button, ErrorState } from "@/design-system/components";

import { useAuth } from "./AuthContext";
import { AuthShowcasePanel } from "./AuthShowcasePanel";

export function LoginPage() {
  const { user, isInitializing, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTarget = (location.state as { from?: string } | null)?.from ?? "/";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!isInitializing && user) {
    return <Navigate to={redirectTarget} replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login({ email: email.trim(), password });
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="grid min-h-screen bg-canvas lg:grid-cols-[minmax(420px,0.9fr)_minmax(420px,1.1fr)]">
      <AuthShowcasePanel />

      <div className="flex items-center justify-center px-6 py-12">
        <div className="aegis-panel w-full max-w-md border-y border-border-subtle bg-surface p-7 lg:border lg:rounded-lg">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-accent-primary/40 bg-accent-primary/12 text-accent-primary">
              <BrandMark className="h-5 w-5" />
            </div>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-text-primary">
                Sign in to AegisGraph
              </h1>
              <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-text-muted">
                Cybersecurity Intelligence Console
              </p>
            </div>
          </div>

          {error ? (
            <div className="mb-4">
              <ErrorState title="Authentication Error" message={error} />
            </div>
          ) : null}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="login-email"
                className="mb-1.5 block text-xs font-medium text-text-secondary"
              >
                Work Email
              </label>
              <input
                id="login-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@organization.io"
                className="w-full rounded-lg border border-border-strong bg-elevated px-3.5 py-2.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none focus:ring-2 focus:ring-accent-primary/25"
              />
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="mb-1.5 block text-xs font-medium text-text-secondary"
              >
                Password
              </label>
              <input
                id="login-password"
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-lg border border-border-strong bg-elevated px-3.5 py-2.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none focus:ring-2 focus:ring-accent-primary/25"
              />
            </div>

            <Button type="submit" variant="primary" className="w-full py-2.5" disabled={submitting}>
              <Lock className="h-3.5 w-3.5" />
              {submitting ? "Authenticating..." : "Sign In"}
            </Button>
          </form>

          <div className="mt-6 border-t border-border-subtle pt-4 text-center text-xs text-text-muted">
            Need a workspace account?{" "}
            <Link to="/register" className="font-semibold text-accent-primary hover:underline">
              Register operator account
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
