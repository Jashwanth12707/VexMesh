import { StatusBadge, type BadgeTone } from './StatusBadge';

interface HeaderProps {
  lifecycleLabel: string;
  lifecycleTone: BadgeTone;
}

export function Header({ lifecycleLabel, lifecycleTone }: HeaderProps) {
  return (
    <header className="site-header">
      <div className="container header-inner">
        <div className="brand">
          <svg
            className="brand-mark"
            viewBox="0 0 32 32"
            fill="none"
            aria-hidden="true"
          >
            <rect
              width="32"
              height="32"
              rx="8"
              fill="#0d131d"
              stroke="#263549"
              strokeWidth="1.5"
            />
            <path
              d="M16 6L24.5 10.2V17.4C24.5 22.1 20.9 25.4 16 26.8C11.1 25.4 7.5 22.1 7.5 17.4V10.2L16 6Z"
              stroke="#38bdf8"
              strokeWidth="1.75"
              strokeLinejoin="round"
            />
            <circle cx="16" cy="12.5" r="1.6" fill="#38bdf8" />
            <circle cx="12" cy="19" r="1.6" fill="#38bdf8" />
            <circle cx="20" cy="19" r="1.6" fill="#38bdf8" />
            <path
              d="M15.1 13.9L12.8 17.6M16.9 13.9L19.2 17.6M13.6 19H18.4"
              stroke="#38bdf8"
              strokeWidth="1.2"
              strokeLinecap="round"
            />
          </svg>
          <div className="brand-text">
            <span className="brand-name">
              VEX<span>Mesh</span> Hub
            </span>
            <span className="brand-tagline">Federated Evidence Verification</span>
          </div>
        </div>

        <nav className="header-nav" aria-label="Primary sections">
          <a href="#intake">Intake</a>
          <a href="#agentic-web">Agentic Web</a>
          <a href="#evidence">Evidence Sources</a>
          <a href="#results">Verification Results</a>
        </nav>

        <div className="header-meta">
          <StatusBadge tone="accent">Milestone 2 · Agentic Web</StatusBadge>
          <StatusBadge tone={lifecycleTone} withDot>
            Ubuntu: {lifecycleLabel}
          </StatusBadge>
        </div>
      </div>
    </header>
  );
}
