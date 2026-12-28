import React from "react";

export function InlineConfirm({
  message,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  busy = false,
  onConfirm,
  onCancel
}) {
  return (
    <div
      className="inline-confirm"
      role="alertdialog"
      aria-live="polite"
      aria-label={message}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !busy) onCancel?.();
      }}
    >
      <p className="inline-confirm-message">{message}</p>
      <div className="inline-confirm-actions">
        <button className="danger-button" type="button" onClick={onConfirm} disabled={busy}>
          {confirmLabel}
        </button>
        <button className="secondary-button" type="button" onClick={onCancel} disabled={busy}>
          {cancelLabel}
        </button>
      </div>
    </div>
  );
}
