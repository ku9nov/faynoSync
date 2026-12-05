import React, { useState } from 'react';
import { StepStatus, TaskData } from '@/components/settings/tuf/types';
import { getStatusColor, getStatusIcon, getTaskStateColor } from '@/components/settings/tuf/utils';
import { BTN_PRIMARY } from '@/components/common/ui';

interface BootstrapProps {
  selectedApp: string;
  isBootstrapSuccess: boolean;
  generatedPayload: string;
  step2Status: StepStatus;
  bootstrapTaskId: string;
  bootstrapLastUpdate: string;
  bootstrapStatus: TaskData | null;
  lastChecked: string;
  onStartBootstrap: (payload: string) => void;
}

export const Bootstrap: React.FC<BootstrapProps> = ({
  selectedApp,
  isBootstrapSuccess,
  generatedPayload,
  step2Status,
  bootstrapTaskId,
  bootstrapLastUpdate,
  bootstrapStatus,
  lastChecked,
  onStartBootstrap,
}) => {
  const [payloadSource, setPayloadSource] = useState<'generated' | 'custom'>('generated');
  const [customPayload, setCustomPayload] = useState<string>('');
  const [customPayloadError, setCustomPayloadError] = useState<string>('');

  const handleCustomPayloadChange = (value: string) => {
    setCustomPayload(value);
    setCustomPayloadError('');
    
    // Validate JSON on change
    if (value.trim()) {
      try {
        JSON.parse(value);
      } catch (e) {
        // Error will be shown on submit
      }
    }
  };

  const handleStartBootstrap = () => {
    let payloadToUse = '';
    
    if (payloadSource === 'generated') {
      if (!generatedPayload) {
        alert('Please generate keys first or use custom payload');
        return;
      }
      payloadToUse = generatedPayload;
    } else {
      if (!customPayload.trim()) {
        setCustomPayloadError('Custom payload is required');
        return;
      }
      
      // Validate JSON
      try {
        JSON.parse(customPayload);
        setCustomPayloadError('');
        payloadToUse = customPayload;
      } catch (e) {
        setCustomPayloadError('Invalid JSON format');
        return;
      }
    }
    
    onStartBootstrap(payloadToUse);
  };

  if (!selectedApp || isBootstrapSuccess) {
    return null;
  }

  return (
    <div className="bg-theme-card p-6 rounded-lg border border-white/15">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-bold text-theme-primary">
          Step 2: Start TUF bootstrapping
        </h2>
        <div className={`flex items-center ${getStatusColor(step2Status)}`}>
          <i className={`fas ${getStatusIcon(step2Status)} mr-2`}></i>
          <span className="text-sm capitalize">{step2Status.replace('-', ' ')}</span>
        </div>
      </div>

      {/* Info about root keys location */}
      <div className="mb-6 p-4 border border-blue-400/45 bg-violet-950/40 rounded-lg">
        <div className="flex items-start">
          <i className="fas fa-info-circle text-blue-300 mr-3 mt-0.5 text-xl"></i>
          <div className="flex-1">
            <h3 className="text-blue-300 font-semibold mb-2">Before you start</h3>
            <p className="text-theme-primary text-sm leading-relaxed mb-2">
              <strong>Checklist:</strong>
            </p>
            <ul className="text-theme-primary text-sm leading-relaxed list-disc list-inside ml-2 space-y-1 mb-3">
              <li><code className="rounded bg-white/10 px-1 text-theme-primary">out/online-keys/*</code> from Step 1 is already in <code className="rounded bg-white/10 px-1 text-theme-primary">ONLINE_KEY_DIR/&lt;admin&gt;/&lt;app&gt;/</code> on the faynosync API server. The server signs targets, snapshot and timestamp itself and cannot finish bootstrapping without them.</li>
              <li>Paste <code className="rounded bg-white/10 px-1 text-theme-primary">out/bootstrap-payload.json</code> into the Custom payload field below.</li>
            </ul>
            <p className="text-theme-primary text-sm leading-relaxed mb-2">
              <strong>Root keys:</strong> <code className="rounded bg-white/10 px-1 text-theme-primary">tuf-kms</code> never writes root private keys to <code className="rounded bg-white/10 px-1 text-theme-primary">out/online-keys/</code> — they stay encrypted in <code className="rounded bg-white/10 px-1 text-theme-primary">keys/root/</code> on the offline machine. There is nothing to remove from <code className="rounded bg-white/10 px-1 text-theme-primary">ONLINE_KEY_DIR</code> — and if it still holds root private keys from an earlier setup, delete them: bootstrapping does not use them.
            </p>
            <p className="text-theme-primary text-sm leading-relaxed mb-2">
              Once the bootstrap task reports success, verify what the repository actually serves:
            </p>
            <div className="rounded-lg border border-white/15 bg-violet-950/50 p-3 font-mono text-xs text-theme-primary overflow-x-auto">
              <div className="whitespace-pre">tuf-kms fetch</div>
            </div>
            <p className="text-theme-primary text-sm leading-relaxed mt-2">
              This needs <code className="rounded bg-white/10 px-1 text-theme-primary">metadata_url</code> in <code className="rounded bg-white/10 px-1 text-theme-primary">tuf-kms.yaml</code> — the optional public metadata URL field in Step 1.
            </p>
          </div>
        </div>
      </div>

      <div className="space-y-4">
        <div>
          <label className="block text-theme-primary mb-2">Payload source</label>
          <div className="space-y-2">
            {/* <label className="flex items-center">
              <input
                type="radio"
                name="payloadSource"
                value="generated"
                checked={payloadSource === 'generated'}
                onChange={(e) => setPayloadSource(e.target.value as 'generated' | 'custom')}
                disabled={!generatedPayload}
                className="mr-2"
              />
              <span className="text-theme-primary">
                Use generated payload (from Step 1)
                {!generatedPayload && <span className="text-white/60 ml-2">(Not available)</span>}
              </span>
            </label> */}
            <label className="flex items-center">
              <input
                type="radio"
                name="payloadSource"
                value="custom"
                checked={payloadSource === 'custom'}
                onChange={(e) => setPayloadSource(e.target.value as 'generated' | 'custom')}
                className="mr-2"
              />
              <span className="text-theme-primary">Use custom payload</span>
            </label>
          </div>
        </div>

        {payloadSource === 'custom' && (
          <div>
            <label className="block text-theme-primary mb-2">Custom payload</label>
            <textarea
              value={customPayload}
              onChange={(e) => handleCustomPayloadChange(e.target.value)}
              placeholder="Paste JSON payload here..."
              rows={8}
              className={`w-full rounded-lg border bg-violet-950/30 px-3 py-2 font-mono text-sm text-theme-primary placeholder:text-white/40 focus:outline-none focus:ring-2 focus:ring-theme-focus ${
                customPayloadError ? 'border-red-500' : 'border-white/15'
              }`}
            />
            {customPayloadError && (
              <p className="text-red-300 text-sm mt-1">{customPayloadError}</p>
            )}
          </div>
        )}

        <button
          onClick={() => {
            console.log('[Bootstrap] Start bootstrap button clicked, step2Status:', step2Status);
            handleStartBootstrap();
          }}
          disabled={step2Status === 'waiting' || step2Status === 'in-progress' || step2Status === 'disabled'}
          className={BTN_PRIMARY}
        >
          {step2Status === 'in-progress' ? (
            <>
              <i className="fas fa-spinner fa-spin mr-2"></i>
              Starting bootstrap...
            </>
          ) : (
            <>
              <i className="fas fa-rocket mr-2"></i>
              Start bootstrap
            </>
          )}
        </button>

        {bootstrapTaskId && (
          <div className="mt-4 rounded-lg border border-white/15 bg-violet-950/30 p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-theme-primary font-semibold">Bootstrap status</span>
              {lastChecked && (
                <span className="text-sm text-theme-primary opacity-70">
                  Last checked: {lastChecked}
                </span>
              )}
            </div>
            <div className="space-y-2 text-sm">
              <div>
                <span className="text-theme-primary opacity-70">Task ID: </span>
                <span className="text-theme-primary font-mono">{bootstrapTaskId}</span>
              </div>
              {bootstrapLastUpdate && (
                <div>
                  <span className="text-theme-primary opacity-70">Last update: </span>
                  <span className="text-theme-primary">
                    {new Date(bootstrapLastUpdate).toLocaleString()}
                  </span>
                </div>
              )}
              {bootstrapStatus && (
                <div>
                  <span className="text-theme-primary opacity-70">Status: </span>
                  <span className={getTaskStateColor(bootstrapStatus.state)}>
                    {bootstrapStatus.state}
                  </span>
                  {bootstrapStatus.result && (
                    <div className="mt-2 pl-4 border-l-2 border-white/15">
                      <div className="text-theme-primary">{bootstrapStatus.result.message}</div>
                      {bootstrapStatus.result.error && (
                        <div className="text-red-300 mt-1">{bootstrapStatus.result.error}</div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
