import { Shield, UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";

import { Button, ErrorState } from "@/design-system/components";

import { useAuth } from "./AuthContext";

export function RegisterPage() {
  const { user, isInitializing, register } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!isInitializing && user) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await register({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        workspace_name: workspaceName.trim() || undefined,
      });
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4 py-10">
      <div className="w-full max-w-md rounded-lg border border-border-subtle bg-surface p-6 shadow-2xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-md border border-accent-primary/30 bg-accent-primary/10 text-accent-primary">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-text-primary">
              Create AegisGraph Account
            </h1>
            <p className="font-mono text-[11px] uppercase tracking-wider text-text-muted">
              Initializes Default Security Workspace
            </p>
          </div>
        </div>

        {error ? (
          <div className="mb-4">
            <ErrorState title="Registration Error" message={error} />
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="reg-name" className="mb-1.5 block text-xs font-medium text-text-secondary">
              Full Name
            </label>
            <input
              id="reg-name"
              type="text"
              required
              minLength={2}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Alex Mercer"
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="reg-email" className="mb-1.5 block text-xs font-medium text-text-secondary">
              Work Email
            </label>
            <input
              id="reg-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="alex@organization.io"
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="reg-ws" className="mb-1.5 block text-xs font-medium text-text-secondary">
              Initial Workspace Name <span className="text-text-muted">(optional)</span>
            </label>
            <input
              id="reg-ws"
              type="text"
              minLength={2}
              value={workspaceName}
              onChange={(e) => setWorkspaceName(e.target.value)}
              placeholder="Core Production Security"
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="reg-password" className="mb-1.5 block text-xs font-medium text-text-secondary">
              Password
            </label>
            <input
              id="reg-password"
              type="password"
              required
              minLength={10}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min 10 chars, upper, lower, digit/symbol"
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <Button type="submit" variant="primary" className="w-full" disabled={submitting}>
            <UserPlus className="h-3.5 w-3.5" />
            {submitting ? "Provisioning Account..." : "Create Account & Workspace"}
          </Button>
        </form>

        <div className="mt-5 border-t border-border-subtle pt-4 text-center text-xs text-text-secondary">
          Already registered?{" "}
          <Link to="/login" className="font-medium text-accent-primary hover:underline">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
