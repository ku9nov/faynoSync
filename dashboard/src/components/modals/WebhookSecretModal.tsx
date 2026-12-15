import React, { useState } from 'react';
import { BaseModal } from '@/components/common/BaseModal';
import { copyToClipboard } from '@/utils/clipboard';
import { ACTION_BUTTON, ACTION_GROUP, BTN_GHOST, NOTE_WARNING } from '@/components/common/ui';

interface WebhookSecretModalProps {
  secret: string;
  webhookName: string;
  rotated: boolean;
  onClose: () => void;
}

export const WebhookSecretModal: React.FC<WebhookSecretModalProps> = ({ secret, webhookName, rotated, onClose }) => {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);

  const handleCopy = async () => {
    const success = await copyToClipboard(secret);
    setCopied(success);
    setCopyError(!success);
    if (success) {
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <BaseModal title="Signing secret" onClose={onClose} className="w-[500px] max-w-[95vw]">
      <p className="mb-3 text-sm text-white/70">
        Webhook: <span className="font-semibold text-theme-primary">{webhookName}</span>
      </p>

      <div className={`${NOTE_WARNING} mb-4 items-start`}>
        <i className="fas fa-exclamation-triangle mt-0.5"></i>
        <div className="space-y-1">
          <p>Copy this secret now. It cannot be shown again.</p>
          {rotated && <p>The previous secret has stopped working.</p>}
        </div>
      </div>

      <div className="flex items-center gap-2 rounded-md border border-white/10 bg-violet-950/40 px-2 py-1.5">
        <p className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-xs text-white/95">{secret}</p>
        <span className={ACTION_GROUP}>
          <button
            type="button"
            onClick={handleCopy}
            className={`${ACTION_BUTTON} ${copied ? 'text-green-400' : 'text-purple-300 hover:bg-purple-400/20'}`}
            title={copied ? 'Copied' : 'Copy secret'}
            aria-label={copied ? 'Copied' : 'Copy secret'}
          >
            <i className={`fas ${copied ? 'fa-check' : 'fa-copy'}`}></i>
          </button>
        </span>
      </div>
      {copyError && <p className="mt-2 text-xs text-red-300">Failed to copy. Select the secret and copy it manually.</p>}

      <p className="mt-4 text-xs text-white/55">
        Every delivery carries <span className="font-mono text-white/80">X-FaynoSync-Signature: sha256=…</span>, an
        HMAC-SHA256 of <span className="font-mono text-white/80">{'{timestamp}.{body}'}</span> with this secret. The
        timestamp is in <span className="font-mono text-white/80">X-FaynoSync-Timestamp</span>.
      </p>

      <div className="mt-6 flex justify-end">
        <button type="button" onClick={onClose} className={BTN_GHOST}>
          Done
        </button>
      </div>
    </BaseModal>
  );
};
