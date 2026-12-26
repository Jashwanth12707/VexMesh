import type { ReactNode } from 'react';

export type BadgeTone = 'neutral' | 'pending' | 'valid' | 'danger' | 'info' | 'accent';

interface StatusBadgeProps {
  tone: BadgeTone;
  withDot?: boolean;
  children: ReactNode;
}

export function StatusBadge({ tone, withDot = false, children }: StatusBadgeProps) {
  return (
    <span className={`badge badge-${tone}`}>
      {withDot && <span className="badge-dot" aria-hidden="true" />}
      {children}
    </span>
  );
}
