export interface RemoteSession {
  base?: string;
  network?: { name?: string };
  invoke: (...args: unknown[]) => Promise<unknown>;
}

export interface RemoteResolver {
  resolveRemote?: (...args: unknown[]) => Promise<RemoteSession>;
}

export interface RemoteEvidenceSnapshot {
  parentSpan: string;
  requestText: string;
  receivedAt: number;
  value: unknown;
}

/** Side observation only: return the original promises and never mutate their values. */
export function observeRemoteEvidence(engine: RemoteResolver, onReturn: (snapshot: RemoteEvidenceSnapshot) => void): void {
  const resolveRemote = engine.resolveRemote;
  if (!resolveRemote) return; // No payload observation: acceptance must remain unvalidated on failure.
  const observed = new WeakSet<RemoteSession>();
  engine.resolveRemote = function (...args) {
    const pending = Reflect.apply(resolveRemote, this, args) as Promise<RemoteSession>;
    void pending.then(session => {
      try {
        if (observed.has(session) || new URL(session.base ?? '').origin !== 'http://localhost:8091' ||
            session.network?.name !== 'ubuntu_security_publisher') return;
        const invoke = session.invoke;
        session.invoke = function (...invokeArgs) {
          const operation = Reflect.apply(invoke, this, invokeArgs) as Promise<unknown>;
          void operation.then(value => {
            try {
              const options = invokeArgs[1] as { parentSpan?: unknown } | undefined;
              const request = invokeArgs[0] as { user_message?: { text?: unknown } } | undefined;
              if (typeof options?.parentSpan !== 'string' || typeof request?.user_message?.text !== 'string') return;
              const envelope = value as { slyData?: Record<string, unknown> } | null;
              const receivedAt = Date.now();
              let snapshot: unknown;
              try { snapshot = structuredClone(envelope?.slyData?.ubuntu_evidence); } catch { /* fail closed */ }
              onReturn({ parentSpan: options.parentSpan, requestText: request.user_message.text, receivedAt, value: snapshot });
            } catch { /* An observation failure must never alter official execution. */ }
          }, () => {});
          return operation;
        };
        observed.add(session);
      } catch { /* Unobservable/immutable sessions retain their original behavior. */ }
    }, () => {});
    return pending;
  };
}
