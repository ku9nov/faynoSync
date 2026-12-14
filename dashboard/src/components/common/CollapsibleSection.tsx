import React from 'react';

interface CollapsibleSectionProps {
  title: string;
  icon: string;
  // Shown next to the title so a collapsed section still tells what it holds.
  summary?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
}

export const CollapsibleSection: React.FC<CollapsibleSectionProps> = ({ title, icon, summary, actions, children }) => {
  const [open, setOpen] = React.useState(false);
  const contentId = React.useId();

  return (
    <div className="mb-4">
      <div className="flex items-center gap-2 rounded-lg border border-white/15 bg-violet-950/30 pr-2 transition-colors hover:bg-violet-950/50">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={contentId}
          onClick={() => setOpen((value) => !value)}
          className="flex min-h-[44px] min-w-0 flex-1 flex-wrap items-center gap-2 px-3 py-2 text-left"
        >
          <i
            className={`fas fa-chevron-right w-3 text-[10px] text-white/60 transition-transform duration-150 ${open ? 'rotate-90' : ''}`}
            aria-hidden="true"
          ></i>
          <i className={`${icon} w-4 text-center text-[13px] text-white/70`} aria-hidden="true"></i>
          <span className="text-[11px] font-semibold uppercase tracking-wide text-white/85">{title}</span>{' '}
          {summary}
        </button>
        {actions}
      </div>
      {open && (
        <div id={contentId} className="mt-3">
          {children}
        </div>
      )}
    </div>
  );
};
