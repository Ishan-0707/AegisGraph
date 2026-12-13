import { X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import { Button, ErrorState } from "@/design-system/components";
import {
  ASSET_ENVIRONMENT_LABELS,
  ASSET_TYPE_LABELS,
  type Asset,
  type AssetCriticality,
  type AssetEnvironment,
  type AssetPayload,
  type AssetType,
} from "@/lib/api/assets";

export interface AssetFormModalProps {
  open: boolean;
  initialAsset?: Asset | null;
  onClose: () => void;
  onSubmit: (payload: AssetPayload) => Promise<void>;
}

const ASSET_TYPES = Object.keys(ASSET_TYPE_LABELS) as AssetType[];
const ENVIRONMENTS = Object.keys(ASSET_ENVIRONMENT_LABELS) as AssetEnvironment[];
const CRITICALITIES: AssetCriticality[] = ["critical", "high", "medium", "low"];

export function AssetFormModal({
  open,
  initialAsset,
  onClose,
  onSubmit,
}: AssetFormModalProps) {
  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState<AssetType>("server");
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [operatingSystem, setOperatingSystem] = useState("");
  const [environment, setEnvironment] = useState<AssetEnvironment>("production");
  const [criticality, setCriticality] = useState<AssetCriticality>("medium");
  const [businessOwner, setBusinessOwner] = useState("");
  const [tagsText, setTagsText] = useState("");
  const [description, setDescription] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    if (initialAsset) {
      setName(initialAsset.name);
      setAssetType(initialAsset.asset_type);
      setHostname(initialAsset.hostname ?? "");
      setIpAddress(initialAsset.ip_address ?? "");
      setOperatingSystem(initialAsset.operating_system ?? "");
      setEnvironment(initialAsset.environment);
      setCriticality(initialAsset.criticality);
      setBusinessOwner(initialAsset.business_owner ?? "");
      setTagsText(initialAsset.tags.join(", "));
      setDescription(initialAsset.description ?? "");
    } else {
      setName("");
      setAssetType("server");
      setHostname("");
      setIpAddress("");
      setOperatingSystem("");
      setEnvironment("production");
      setCriticality("medium");
      setBusinessOwner("");
      setTagsText("");
      setDescription("");
    }
    setError(null);
  }, [initialAsset, open]);

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const tags = tagsText
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      await onSubmit({
        name: name.trim(),
        asset_type: assetType,
        hostname: hostname.trim() || null,
        ip_address: ipAddress.trim() || null,
        operating_system: operatingSystem.trim() || null,
        environment,
        criticality,
        business_owner: businessOwner.trim() || null,
        tags,
        description: description.trim() || null,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save asset.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={initialAsset ? "Edit Asset" : "Register Asset"}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-border-strong bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-border-subtle px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-text-primary">
              {initialAsset ? `Edit Asset: ${initialAsset.name}` : "Register Security Asset"}
            </h2>
            <p className="text-[11px] text-text-muted">
              Register an asset within the active workspace.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close asset modal"
            className="rounded p-1 text-text-muted hover:bg-elevated hover:text-text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          {error ? <ErrorState title="Asset Validation Error" message={error} /> : null}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="asset-name" className="mb-1 block text-xs font-medium text-text-secondary">
                Asset Name *
              </label>
              <input
                id="asset-name"
                type="text"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-auth-gateway"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="asset-type" className="mb-1 block text-xs font-medium text-text-secondary">
                Category *
              </label>
              <select
                id="asset-type"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value as AssetType)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {ASSET_TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="asset-hostname" className="mb-1 block text-xs font-medium text-text-secondary">
                Hostname or Identifier
              </label>
              <input
                id="asset-hostname"
                type="text"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="auth-gw-01.internal"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="asset-ip" className="mb-1 block text-xs font-medium text-text-secondary">
                IP Address
              </label>
              <input
                id="asset-ip"
                type="text"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                placeholder="10.24.18.42"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="asset-env" className="mb-1 block text-xs font-medium text-text-secondary">
                Environment *
              </label>
              <select
                id="asset-env"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                {ENVIRONMENTS.map((env) => (
                  <option key={env} value={env}>
                    {ASSET_ENVIRONMENT_LABELS[env]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="asset-crit" className="mb-1 block text-xs font-medium text-text-secondary">
                Criticality *
              </label>
              <select
                id="asset-crit"
                value={criticality}
                onChange={(e) => setCriticality(e.target.value as AssetCriticality)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                {CRITICALITIES.map((c) => (
                  <option key={c} value={c}>
                    {c.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="asset-os" className="mb-1 block text-xs font-medium text-text-secondary">
                Operating System / Runtime
              </label>
              <input
                id="asset-os"
                type="text"
                value={operatingSystem}
                onChange={(e) => setOperatingSystem(e.target.value)}
                placeholder="Ubuntu 24.04 LTS"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="asset-owner" className="mb-1 block text-xs font-medium text-text-secondary">
                Business Owner
              </label>
              <input
                id="asset-owner"
                type="text"
                value={businessOwner}
                onChange={(e) => setBusinessOwner(e.target.value)}
                placeholder="Platform Security Team"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="asset-tags" className="mb-1 block text-xs font-medium text-text-secondary">
              Tags <span className="text-text-muted">(comma-separated)</span>
            </label>
            <input
              id="asset-tags"
              type="text"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="internet-facing, pii, tier-0"
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="asset-desc" className="mb-1 block text-xs font-medium text-text-secondary">
              Description
            </label>
            <textarea
              id="asset-desc"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Purpose, network zone, and boundary notes..."
              className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-border-subtle pt-4">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting ? "Saving..." : initialAsset ? "Save Asset" : "Register Asset"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
