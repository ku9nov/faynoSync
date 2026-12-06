import { useEffect, useId, useRef } from 'react';
import type { MouseEvent } from 'react';

// Only the most recently opened modal reacts to Escape, so a nested modal closes alone.
const escapeStack: object[] = [];

export function useBackdropClose(onClose: () => void, enabled = true) {
  const downOnBackdrop = useRef(false);
  const onCloseRef = useRef(onClose);
  const titleId = useId();
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!enabled) return;
    const entry = {};
    escapeStack.push(entry);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.isComposing || e.defaultPrevented) return;
      if (escapeStack[escapeStack.length - 1] !== entry) return;
      e.preventDefault();
      onCloseRef.current();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      escapeStack.splice(escapeStack.indexOf(entry), 1);
    };
  }, [enabled]);

  return {
    role: 'dialog' as const,
    'aria-modal': true,
    // Put this id on the dialog's title so the dialog is announced by name.
    'aria-labelledby': titleId,
    onMouseDown: (e: MouseEvent) => {
      downOnBackdrop.current = e.target === e.currentTarget;
    },
    onClick: (e: MouseEvent) => {
      if (enabled && e.target === e.currentTarget && downOnBackdrop.current) {
        onClose();
      }
    },
  };
}

export default useBackdropClose;
