import React, { useState } from 'react';
import { TufConfig } from '@/components/settings/tuf/types';
import { MetadataUpdatePanel } from '@/components/settings/tuf/MetadataUpdatePanel';
import { BTN_PRIMARY, FIELD_INPUT } from '@/components/common/ui';

const STANDARD_EXPIRATIONS = new Set(['root_expiration', 'targets_expiration', 'snapshot_expiration', 'timestamp_expiration']);

interface ConfigProps {
  selectedApp: string;
  isBootstrapSuccess: boolean;
  tufConfig: TufConfig | null;
  configLoading: boolean;
  configUpdating: boolean;
  editableExpiration: {
    targets: number;
    snapshot: number;
    timestamp: number;
  };
  onLoadConfig: () => void;
  onUpdateConfig: (expiration: { targets: number; snapshot: number; timestamp: number }) => void;
  onResetConfigLoaded: () => void;
  onUpdateMetadata: (roles: string[]) => Promise<void> | void;
}

export const Config: React.FC<ConfigProps> = ({
  selectedApp,
  isBootstrapSuccess,
  tufConfig,
  configLoading,
  configUpdating,
  editableExpiration,
  onLoadConfig,
  onUpdateConfig,
  onResetConfigLoaded,
  onUpdateMetadata,
}) => {
  const [showConfig, setShowConfig] = useState(false);
  const [localExpiration, setLocalExpiration] = useState(editableExpiration);

  React.useEffect(() => {
    setLocalExpiration(editableExpiration);
  }, [editableExpiration]);

  const handleRefresh = () => {
    onResetConfigLoaded();
    onLoadConfig();
  };

  const handleUpdateConfig = () => {
    onUpdateConfig(localExpiration);
  };

  if (!selectedApp || !isBootstrapSuccess) {
    return null;
  }

  const days = (n: number) => (n === 1 ? '1 day' : `${n} days`);

  const delegatedExpirations = tufConfig
    ? Object.entries(tufConfig).flatMap(([key, value]) =>
        key.endsWith('_expiration') && !STANDARD_EXPIRATIONS.has(key) && typeof value === 'number'
          ? [{ role: key.slice(0, -'_expiration'.length), days: value }]
          : [],
      )
    : [];

  const details = tufConfig
    ? [
        { label: 'Bootstrap ID', value: tufConfig.bootstrap, mono: true, wide: true },
        { label: 'Root expiration', value: days(tufConfig.root_expiration) },
        { label: 'Root keys', value: tufConfig.root_num_keys },
        { label: 'Root threshold', value: tufConfig.root_threshold },
        { label: 'Targets online key', value: tufConfig.targets_online_key ? 'Yes' : 'No' },
        { label: 'Targets keys', value: tufConfig.targets_num_keys },
        { label: 'Targets threshold', value: tufConfig.targets_threshold },
        { label: 'Snapshot keys', value: tufConfig.snapshot_num_keys },
        { label: 'Snapshot threshold', value: tufConfig.snapshot_threshold },
        { label: 'Timestamp keys', value: tufConfig.timestamp_num_keys },
        { label: 'Timestamp threshold', value: tufConfig.timestamp_threshold },
        ...delegatedExpirations.map(({ role, days: n }) => ({
          label: 'Delegated role expiration',
          value: `${role}: ${days(n)}`,
        })),
      ]
    : [];

  const expirationFields = tufConfig
    ? ([
        { key: 'targets', label: 'Targets expiration (days)', current: tufConfig.targets_expiration },
        { key: 'snapshot', label: 'Snapshot expiration (days)', current: tufConfig.snapshot_expiration },
        { key: 'timestamp', label: 'Timestamp expiration (days)', current: tufConfig.timestamp_expiration },
      ] as const)
    : [];

  return (
    <div className="bg-theme-card p-6 rounded-lg border border-white/15">
      <button
        type="button"
        onClick={() => setShowConfig(!showConfig)}
        aria-expanded={showConfig}
        className="flex w-full items-center justify-between text-left text-theme-primary transition-colors"
      >
        <h2 className="text-lg font-bold">Update TUF config</h2>
        <i className={`fas fa-chevron-${showConfig ? 'up' : 'down'}`}></i>
      </button>

      {showConfig && (
        <div className="mt-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="font-semibold text-theme-primary">Configuration details</h3>
            <button
              type="button"
              onClick={handleRefresh}
              disabled={configLoading}
              className="rounded-md px-2 py-1 text-sm text-white/80 transition-colors hover:bg-white/10 hover:text-theme-primary disabled:opacity-50"
              title="Reload config"
            >
              <i className={`fas fa-sync ${configLoading ? 'fa-spin' : ''} mr-2`}></i>
              Refresh
            </button>
          </div>
          {configLoading ? (
            <div className="text-center py-8">
              <i className="fas fa-spinner fa-spin text-theme-primary text-2xl mb-2"></i>
              <p className="text-theme-primary opacity-70">Loading config...</p>
            </div>
          ) : tufConfig ? (
            <div className="space-y-6">
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                {details.map(({ label, value, mono, wide }, i) => (
                  <div
                    key={`${label}-${i}`}
                    className={`rounded-lg border border-white/15 bg-violet-950/30 p-3${wide ? ' col-span-2' : ''}`}
                  >
                    <div className="text-sm text-white/70 mb-1">{label}</div>
                    <div className={`text-theme-primary${mono ? ' font-mono text-sm break-all' : ''}`}>{value}</div>
                  </div>
                ))}
              </div>

              <div>
                <h3 className="font-semibold text-theme-primary mb-3">Expiration settings</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {expirationFields.map(({ key, label, current }) => (
                    <div key={key} className="rounded-lg border border-white/15 bg-violet-950/30 p-4">
                      <label htmlFor={`tuf-expiration-${key}`} className="block text-sm text-theme-primary mb-2">
                        {label}
                      </label>
                      <input
                        id={`tuf-expiration-${key}`}
                        type="number"
                        value={localExpiration[key]}
                        onChange={(e) => setLocalExpiration(prev => ({ ...prev, [key]: parseInt(e.target.value) || 0 }))}
                        className={FIELD_INPUT}
                        min="1"
                      />
                      <p className="text-xs text-white/70 mt-1">Current: {days(current)}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex justify-end">
                <button
                  onClick={handleUpdateConfig}
                  disabled={configUpdating}
                  className={BTN_PRIMARY}
                >
                  {configUpdating ? (
                    <>
                      <i className="fas fa-spinner fa-spin mr-2"></i>
                      Updating...
                    </>
                  ) : (
                    <>
                      <i className="fas fa-save mr-2"></i>
                      Update config
                    </>
                  )}
                </button>
              </div>

              {/* Metadata Update Section */}
              {tufConfig && (
                <MetadataUpdatePanel onUpdateMetadata={onUpdateMetadata} />
              )}
            </div>
          ) : (
            <div className="text-center py-8">
              <p className="text-theme-primary opacity-70">No config available</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
