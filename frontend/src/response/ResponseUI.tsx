import {useEffect, useRef} from 'react';
import type {ReactNode} from 'react';
import {RefreshCw} from 'lucide-react';
import {maxOffset} from './model';
import {responseError} from './api';

export function Feedback({error, pending, children}: {error: unknown; pending: boolean; children: ReactNode}) {
  if (error) return <p className="error" role="alert">{responseError(error)}</p>;
  if (pending) return <p role="status">Loading records...</p>;
  return children;
}

export function Refresh({busy, refresh}: {busy: boolean; refresh: () => void}) {
  return <button type="button" disabled={busy} onClick={refresh}><RefreshCw size={15}/> Refresh</button>;
}

export function Pager({offset, size, count, busy, change}: {
  offset: number; size: number; count: number; busy: boolean; change: (offset: number) => void;
}) {
  return <div className="response-toolbar response-pager" aria-label="Pagination">
    <button type="button" disabled={busy || offset === 0} onClick={() => change(Math.max(0, offset - size))}>Previous</button>
    <span>Page {Math.floor(offset / size) + 1}</span>
    <button type="button" disabled={busy || count < size || offset + size > maxOffset}
      onClick={() => change(offset + size)}>Next</button>
  </div>;
}

export function Modal({title, labelId, busy, dismiss, children}: {
  title: string; labelId: string; busy?: boolean; dismiss: () => void; children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => { element?.close(); };
  }, []);
  return <dialog ref={dialog} aria-labelledby={labelId} className="panel response-dialog"
    onCancel={event => { event.preventDefault(); if (!busy) dismiss(); }}>
    <div className="page-heading"><h2 id={labelId}>{title}</h2>
      <button type="button" disabled={busy} onClick={dismiss}>Close</button>
    </div>
    {children}
  </dialog>;
}
