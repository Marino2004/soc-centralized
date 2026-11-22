import { useEffect, useId } from 'react';
import { createPortal } from 'react-dom';
import { CloseIcon } from './Icons';

/** Modale accessible : Échap, clic sur l'overlay, focus initial, scroll verrouillé. */
export default function Modal({ title, onClose, toolbar, children }) {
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
