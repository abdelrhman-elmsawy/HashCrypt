import React, { useCallback, useEffect, useRef, useState } from "react";
import { InlineConfirm } from "./InlineConfirm.jsx";

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_ENTRIES = 250000;
const MAX_ENTRY_BYTES = 4096;

function parseWordlist(content) {
  if (typeof content !== "string" || new TextEncoder().encode(content).length > MAX_BYTES) throw new Error("Wordlists are limited to 10 MiB.");
  if (content.includes("\u0000")) throw new Error("Binary or NUL-containing files are not supported.");
  const entries = content.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")
    .filter((line) => line.trim().length > 0 && !line.trimStart().startsWith("#"));
  if (!entries.length) throw new Error("No usable candidate entries were found.");
  if (entries.length > MAX_ENTRIES) throw new Error("The wordlist exceeds 250,000 entries.");
  const encoder = new TextEncoder();
  if (entries.some((entry) => encoder.encode(entry).length > MAX_ENTRY_BYTES)) throw new Error("Each candidate must be 4 KiB or smaller.");
  return entries;
}

export default function Wordlists({ adapter, onImport, onClear, onLibraryChange, currentWordlist, libraryRevision = 0 }) {
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [libraryLoading, setLibraryLoading] = useState(true);
  const [deletingId, setDeletingId] = useState("");
  const [confirmDeleteItem, setConfirmDeleteItem] = useState(null);
  const [error, setError] = useState("");
  const [libraryError, setLibraryError] = useState("");
  const [message, setMessage] = useState("");
  const [dragging, setDragging] = useState(false);
  const [pendingUpload, setPendingUpload] = useState(null);
  const [wordlists, setWordlists] = useState([]);
  const libraryRequest = useRef(0);

  const refreshLibrary = useCallback(async () => {
    if (!adapter) { setLibraryLoading(false); setLibraryError("Backend adapter is unavailable."); return; }
    const requestId = ++libraryRequest.current;
    setLibraryLoading(true); setLibraryError("");
    try {
      const result = await adapter.getWordlists();
      if (requestId !== libraryRequest.current) return;
      setWordlists(result.wordlists);
    } catch (cause) {
      if (requestId === libraryRequest.current) {
        setLibraryError(cause instanceof Error ? cause.message : "Unable to load saved wordlists.");
      }
    } finally {
      if (requestId === libraryRequest.current) setLibraryLoading(false);
    }
  }, [adapter]);

  useEffect(() => { refreshLibrary(); }, [refreshLibrary, libraryRevision]);
  useEffect(() => { if (currentWordlist?.id) setPendingUpload(null); }, [currentWordlist?.id]);

  const readFile = async (file) => {
    if (!file) return;
    setError(""); setMessage(""); setLoading(true);
    try {
      if (file.size === 0) throw new Error("The selected wordlist is empty.");
      if (file.size > MAX_BYTES) throw new Error("Wordlists are limited to 10 MiB.");
      let decoded;
      try {
        decoded = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      } catch {
        throw new Error("The wordlist could not be read. Please use a valid UTF-8 text file.");
      }
      const entries = parseWordlist(decoded);
      onImport({ name: file.name, entries, bytes: file.size, content: decoded });
      setPendingUpload({ name: file.name, content: decoded });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The wordlist could not be read.");
    } finally { setLoading(false); }
  };

  const saveToLibrary = async () => {
    if (!pendingUpload || !adapter) return;
    setSaving(true); setError(""); setMessage("");
    try {
      const saved = await adapter.uploadWordlist(pendingUpload.name, pendingUpload.content);
      setMessage("Saved " + saved.name + " to the server library.");
      setPendingUpload(null);
      if (currentWordlist) onImport?.({ ...currentWordlist, id: saved.id, name: saved.name, bytes: saved.bytes });
      await refreshLibrary();
      onLibraryChange?.(saved.id);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The wordlist could not be saved.");
    } finally { setSaving(false); }
  };

  const useSaved = async (item) => {
    setLoading(true); setError(""); setMessage("");
    try {
      const saved = await adapter.getWordlist(item.id);
      const entries = parseWordlist(saved.content);
      onImport({ name: saved.name, entries, bytes: saved.bytes, content: saved.content, id: saved.id });
      setPendingUpload(null);
      setMessage("Loaded " + saved.name + " into the current audit form.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The saved wordlist could not be loaded.");
    } finally { setLoading(false); }
  };

  const requestRemoveSaved = (item) => {
    setConfirmDeleteItem(item);
  };

  const removeSaved = async (item) => {
    libraryRequest.current += 1;
    setDeletingId(item.id); setError(""); setMessage("");
    try {
      await adapter.deleteWordlist(item.id);
      libraryRequest.current += 1;
      setWordlists((old) => old.filter((entry) => entry.id !== item.id));
      onLibraryChange?.();
      setMessage("Deleted " + item.name + ".");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The wordlist could not be deleted.");
    } finally {
      setDeletingId("");
      setConfirmDeleteItem(null);
    }
  };

  return <section className="wordlists-workspace" id="wordlists" aria-labelledby="wordlists-heading">
    <div className="section-heading"><div><div className="eyebrow">INPUT LIBRARY</div><h2 id="wordlists-heading">Wordlists</h2><p>Import local UTF-8 files, then save reusable lists securely in the configured backend.</p></div></div>
    <section className="panel">
      <div className="panel-head"><h2>Import a wordlist</h2><span className="tag">10 MiB max</span></div>
      <div className="panel-body">
        <label className={"wordlist-dropzone" + (dragging ? " dragging" : "")} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(event) => { event.preventDefault(); setDragging(false); readFile(event.dataTransfer.files?.[0]); }}>
          <input type="file" accept=".txt,text/plain" disabled={loading || saving} onChange={(event) => { readFile(event.target.files?.[0]); event.target.value = ""; }} />
          <strong>{loading ? "Validating wordlist…" : "Choose a text file or drop it here"}</strong>
          <span>UTF-8 text · up to 10 MiB · 250,000 entries · 4 KiB per entry</span>
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        {message && <p className="success-message" role="status">{message}</p>}
        {currentWordlist ? <div className="wordlist-loaded">
          <div className="wordlist-loaded-head"><div><strong>{currentWordlist.name}</strong><p>{currentWordlist.entries.length.toLocaleString()} usable entries · {(currentWordlist.bytes / 1024).toFixed(1)} KiB</p></div><div className="wordlist-actions"><button className="secondary-button" type="button" disabled={saving} onClick={onClear}>Remove from form</button>{pendingUpload && <button className="primary-button" type="button" disabled={saving} onClick={saveToLibrary}>{saving ? "Saving…" : "Save to server library"}</button>}</div></div>
          <div className="wordlist-preview"><strong>Preview</strong>{currentWordlist.entries.slice(0, 12).map((entry, index) => <code key={index}>{entry}</code>)}</div>
          <p className="tool-disclaimer">Local imports stay in browser memory until you explicitly save them or create an audit job.</p>
        </div> : <p className="empty-state">No wordlist imported into the current audit form.</p>}
      </div>
    </section>
    <section className="panel wordlist-library-panel">
      <div className="panel-head"><h2>Saved server library</h2><button className="secondary-button" type="button" onClick={async () => { await refreshLibrary(); onLibraryChange?.(); }} disabled={libraryLoading}>{libraryLoading ? "Refreshing…" : "Refresh library"}</button></div>
      <div className="panel-body">
        {libraryError && <p className="form-error" aria-live="polite">{libraryError}</p>}
        {confirmDeleteItem && (
          <InlineConfirm
            message={'Delete "' + confirmDeleteItem.name + '" from the server library?'}
            confirmLabel={deletingId === confirmDeleteItem.id ? "Deleting…" : "Confirm delete"}
            busy={deletingId === confirmDeleteItem.id}
            onConfirm={() => removeSaved(confirmDeleteItem)}
            onCancel={() => setConfirmDeleteItem(null)}
          />
        )}
        {libraryLoading ? <p className="empty-state">Loading saved wordlists…</p> : wordlists.length === 0 ? <p className="empty-state">No saved wordlists in this backend yet.</p> : <div className="wordlist-library-list">
          {wordlists.map((item) => <div className="wordlist-library-item" key={item.id}>
            <div className="wordlist-library-meta"><strong>{item.name}</strong><span>{item.entries.toLocaleString()} entries · {(item.bytes / 1024).toFixed(1)} KiB</span></div>
            <div className="wordlist-actions"><button className="secondary-button" type="button" disabled={loading || deletingId === item.id} onClick={() => useSaved(item)}>Use in audit</button><button className="danger-button" type="button" disabled={deletingId === item.id} onClick={() => requestRemoveSaved(item)}>{deletingId === item.id ? "Deleting…" : "Delete"}</button></div>
          </div>)}
        </div>}
        <p className="tool-disclaimer">Saved files are stored under the backend's private application data directory. File-system paths are never returned to the browser.</p>
      </div>
    </section>
  </section>;
}
