import React, { useState } from "react";

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_TARGETS = 100_000;

function inspectHashlist(source) {
  if (typeof source !== "string") throw new Error("The selected file could not be read as text.");
  if (source.includes("\u0000")) throw new Error("Binary or NUL-containing files are not supported.");
  const lines = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const rows = [];
  const seen = new Set();
  let duplicates = 0;
  let malformed = 0;

  for (let index = 0; index < lines.length; index += 1) {
    const value = lines[index].trim();
    if (!value || value.startsWith("#")) continue;
    if (value.length > 4096 || /\s/.test(value)) {
      malformed += 1;
      rows.push({ line: index + 1, value, issue: "Whitespace or line length is not supported." });
      continue;
    }
    const separator = value.indexOf(":");
    const digest = separator > 0 ? value.slice(separator + 1).trim() : value;
    if (!digest || digest.length > 4096 || (separator === 0) || (separator === value.length - 1)) {
      malformed += 1;
      rows.push({ line: index + 1, value, issue: "Expected a digest or algorithm:digest entry." });
      continue;
    }
    const key = value.toLowerCase();
    if (seen.has(key)) {
      duplicates += 1;
      continue;
    }
    seen.add(key);
    rows.push({ line: index + 1, value, issue: "" });
    if (seen.size > MAX_TARGETS) throw new Error("Hashlists are limited to 100,000 unique targets.");
  }

  if (!rows.length) throw new Error("No usable hash targets were found.");
  return { rows, unique: seen.size, duplicates, malformed };
}

export default function HashlistImport({ adapter, onImported, onLibraryChange }) {
  const [inspection, setInspection] = useState(null);
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [dragging, setDragging] = useState(false);

  const readFile = async (file) => {
    setError("");
    setNotice("");
    setInspection(null);
    setPending(null);
    if (!file) return;
    if (file.size === 0) { setError("The selected hashlist is empty."); return; }
    if (file.size > MAX_BYTES) { setError("Hashlists are limited to 10 MiB."); return; }
    setBusy("read");
    try {
      let source;
      try {
        source = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      } catch {
        throw new Error("The hashlist could not be read. Please use valid UTF-8 text.");
      }
      const result = inspectHashlist(source);
      setInspection({ ...result, name: file.name, bytes: file.size });
      setPending({ name: file.name, source });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The hashlist could not be inspected.");
    } finally {
      setBusy("");
    }
  };

  const save = async () => {
    if (!pending || !adapter) return;
    setBusy("save");
    setError("");
    setNotice("");
    try {
      const saved = await adapter.uploadWordlist(pending.name, pending.source);
      onImported?.(saved);
      onLibraryChange?.(saved.id);
      setPending(null);
      setNotice("Hashlist saved to the backend library. Select it in the Python hashlist or Rust audit-job form.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The hashlist could not be saved.");
    } finally {
      setBusy("");
    }
  };

  return <section className="panel hashlist-import-panel" id="hashlist-import" aria-labelledby="hashlist-import-heading">
    <div className="panel-head">
      <div><h2 id="hashlist-import-heading">Import a hashlist</h2><p className="panel-subtitle">Inspect a target file before saving it to the shared backend library.</p></div>
      <span className="tag">10 MiB · 100,000 targets</span>
    </div>
    <div className="panel-body">
      <label
        className={"hashlist-dropzone" + (dragging ? " dragging" : "")}
        htmlFor="hashlist-import-file"
        onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => { event.preventDefault(); setDragging(false); readFile(event.dataTransfer.files?.[0]); }}
      >
        <input id="hashlist-import-file" type="file" accept=".txt,text/plain" disabled={busy !== ""} onChange={(event) => { readFile(event.currentTarget.files?.[0]); event.currentTarget.value = ""; }} />
        <strong>{busy === "read" ? "Inspecting hashlist…" : "Choose a hashlist text file or drop it here"}</strong>
        <span>UTF-8 text · one target per line · blank lines and # comments ignored</span>
      </label>
      {error && <p className="form-error" role="alert">{error}</p>}
      {notice && <p className="success-message" role="status">{notice}</p>}
      {inspection && <div className="result-card" aria-live="polite">
        <strong>{inspection.name}</strong>
        <div className="capability-list">
          <div className="capability-row"><span>Unique targets</span><strong>{inspection.unique.toLocaleString()}</strong></div>
          <div className="capability-row"><span>Duplicate lines ignored in preview</span><strong>{inspection.duplicates.toLocaleString()}</strong></div>
          <div className="capability-row"><span>Malformed lines</span><strong>{inspection.malformed.toLocaleString()}</strong></div>
          <div className="capability-row"><span>File size</span><strong>{(inspection.bytes / 1024).toFixed(1)} KiB</strong></div>
        </div>
        <div className="wordlist-preview"><strong>Preview</strong>{inspection.rows.slice(0, 12).map((row) => <code key={row.line}>L{row.line}: {row.value}{row.issue ? " — " + row.issue : ""}</code>)}</div>
        {inspection.malformed > 0 && <p className="form-error">Fix malformed lines before starting an audit. The backend performs authoritative algorithm and digest validation when the audit starts.</p>}
        <button className="primary-button" type="button" disabled={!pending || busy !== "" || inspection.malformed > 0} onClick={save}>{busy === "save" ? "Saving…" : "Save hashlist to backend library"}</button>
      </div>}
      <p className="tool-disclaimer">This preview checks text structure and duplicate entries only. The selected backend remains authoritative for algorithm support, digest validity, mixed-format restrictions and audit limits. Only import hash targets you own or are explicitly authorized to test.</p>
    </div>
  </section>;
}
