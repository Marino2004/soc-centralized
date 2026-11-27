import { useEffect, useId } from 'react';
import { createPortal } from 'react-dom';
import { ChevronLeft, CloseIcon } from './Icons';

/** Modale accessible : Échap, clic sur l'overlay, focus initial, scroll verrouillé. */
export default function Modal({ title, onClose, onBack, backLabel = 'Retour', toolbar, children }) {
  const titleId = useId();

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose();
    document.addEventListener('keydown', onKey);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = prevOverflow;
    };
  }, [onClose]);

  return createPortal(
    <div
      className="modal-overlay"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div className="modal clay-surface" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="modal-head">
          {onBack && (
            <button type="button" className="clay-btn clay-btn-secondary clay-btn-sm" onClick={onBack}>
              <ChevronLeft /> {backLabel}
            </button>
          )}
          <strong id={titleId}>{title}</strong>
          <button
            type="button"
            className="clay-btn clay-btn-secondary clay-btn-icon clay-btn-sm"
            onClick={onClose}
            aria-label="Fermer"
            autoFocus
          >
            <CloseIcon />
          </button>
        </div>
        {toolbar && <div className="modal-toolbar">{toolbar}</div>}
        <div className="modal-body">{children}</div>
      </div>
    </div>,
    document.body
  );
}
