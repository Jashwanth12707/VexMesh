import { useRef, useState } from 'react';
import type { ChangeEvent, DragEvent, ReactNode } from 'react';
import { FileCode2, FileWarning, UploadCloud, X } from 'lucide-react';
import type { UploadedArtifact, ValidationState } from '../types/artifacts';
import { formatBytes } from '../services/fileValidation';
import { StatusBadge, type BadgeTone } from './StatusBadge';

interface UploadCardProps<TSummary> {
  id: string;
  title: string;
  subtitle: string;
  accept: string;
  formatHint: string;
  icon: ReactNode;
  artifact: UploadedArtifact<TSummary> | null;
  isValidating: boolean;
  onFileSelected: (file: File) => void;
  onClear: () => void;
  renderSummary?: (summary: TSummary) => ReactNode;
}

function stateBadge(state: ValidationState, isValidating: boolean): { tone: BadgeTone; label: string } {
  if (isValidating) return { tone: 'info', label: 'Validating' };
  switch (state) {
    case 'valid':
      return { tone: 'valid', label: 'Validated locally' };
    case 'warning':
      return { tone: 'pending', label: 'Warning' };
    case 'invalid':
      return { tone: 'danger', label: 'Invalid' };
    default:
      return { tone: 'neutral', label: 'No file selected' };
  }
}

export function UploadCard<TSummary>({
  id,
  title,
  subtitle,
  accept,
  formatHint,
  icon,
  artifact,
  isValidating,
  onFileSelected,
  onClear,
  renderSummary,
}: UploadCardProps<TSummary>) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const currentState: ValidationState = isValidating
    ? 'validating'
    : artifact?.validationState ?? 'idle';
  const badge = stateBadge(currentState, isValidating);

  function handleChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) {
      onFileSelected(file);
    }
    event.target.value = '';
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      onFileSelected(file);
    }
  }

  function handleDragOver(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    if (!isDragging) setIsDragging(true);
  }

  function handleDragLeave() {
    setIsDragging(false);
  }

  function openPicker() {
    inputRef.current?.click();
  }

  const dropzoneClasses = [
    'dropzone',
    isDragging ? 'is-dragging' : '',
    currentState === 'valid' ? 'state-valid' : '',
    currentState === 'warning' ? 'state-warning' : '',
    currentState === 'invalid' ? 'state-invalid' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <article className="card upload-card">
      <div className="upload-card-head">
        <div className="upload-card-title-group">
          <div className="icon-box" aria-hidden="true">
            {icon}
          </div>
          <div>
            <h3 className="upload-card-title">{title}</h3>
            <div className="upload-card-meta">{subtitle}</div>
          </div>
        </div>
        <StatusBadge tone={badge.tone} withDot>
          {badge.label}
        </StatusBadge>
      </div>

      <div
        className={dropzoneClasses}
        role="button"
        tabIndex={0}
        aria-label={`Upload ${title}`}
        onClick={openPicker}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            openPicker();
          }
        }}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <input
          ref={inputRef}
          id={id}
          type="file"
          accept={accept}
          onChange={handleChange}
          className="sr-only"
        />
        <UploadCloud size={22} aria-hidden="true" color="#38bdf8" />
        <div className="dropzone-title">
          {artifact ? 'Drop a replacement file or click to browse' : 'Drop file here or click to browse'}
        </div>
        <div className="dropzone-hint">{formatHint} · processed locally in your browser</div>
      </div>

      {artifact && (
        <div className="file-summary-box" aria-live="polite">
          <div className="file-summary-top">
            <div className="file-name-group">
              {artifact.validationState === 'invalid' ? (
                <FileWarning size={15} color="#fb7185" aria-hidden="true" />
              ) : (
                <FileCode2 size={15} color="#9fb0c7" aria-hidden="true" />
              )}
              <span className="file-name" title={artifact.fileName}>
                {artifact.fileName}
              </span>
              <span className="file-size">{formatBytes(artifact.fileSizeBytes)}</span>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onClear}
              aria-label={`Remove ${artifact.fileName}`}
            >
              <X size={14} aria-hidden="true" />
              Remove
            </button>
          </div>

          <div
            className={`file-message ${
              artifact.validationState === 'valid'
                ? 'is-valid'
                : artifact.validationState === 'warning'
                  ? 'is-warning'
                  : artifact.validationState === 'invalid'
                    ? 'is-invalid'
                    : ''
            }`}
          >
            {artifact.message}
          </div>

          {artifact.summary && renderSummary && (
            <div className="file-stats-grid">{renderSummary(artifact.summary)}</div>
          )}

          {artifact.issues.length > 0 && (
            <ul className="file-issues">
              {artifact.issues.map((issue, idx) => (
                <li key={idx}>{issue}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </article>
  );
}
