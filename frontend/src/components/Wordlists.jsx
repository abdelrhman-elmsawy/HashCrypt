import React, { useState } from "react";

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_ENTRIES = 250000;
const MAX_ENTRY_BYTES = 4096;

export default function Wordlists({ onImport, onClear, currentWordlist }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);

  const readFile = async (file) => {
    if (!file) return;
    setError(""); setLoading(true);
    try {
      if (file.size === 0) throw new Error("The selected wordlist is empty.");
      if (file.size > MAX_BYTES) throw new Error("Wordlists are limited to 10 MiB.");
      const buffer = await file.arrayBuffer();
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
      if (decoded.includes("\u0000")) throw new Error("Binary or NUL-containing files are not supported.");
      const entries = decoded.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")
        .filter((line) => line.trim().length > 0 && !line.trimStart().startsWith("#"));
      if (!entries.length) throw new Error("No usable candidate entries were found.");
      if (entries.length > MAX_ENTRIES) throw new Error("The wordlist exceeds 250,000 entries.");
      const encoder = new TextEncoder();
      if (entries.some((entry) => encoder.encode(entry).length > MAX_ENTRY_BYTES)) {
        throw new Error("Each candidate must be 4 KiB or smaller.");
      }
      onImport({ name: file.name, entries, bytes: file.size });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The wordlist could not be read.");
    } finally { setLoading(false); }
  };

  return <section className="wordlists-workspace" id="wordlists" aria-labelledby="wordlists-heading">
    <div className="section-heading"><div><div className="eyebrow">INPUT LIBRARY</div><h2 id="wordlists-heading">Wordlists</h2><p>Import and validate a local UTF-8 candidate file before using it in an audit job.</p></div></div>
    <section className="panel">
      <div className="panel-head"><h2>Local wordlist import</h2><span className="tag">Browser memory only</span></div>
      <div className="panel-body">
        <label className={"wordlist-dropzone" + (dragging ? " dragging" : "")} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(event) => { event.preventDefault(); setDragging(false); readFile(event.dataTransfer.files?.[0]); }}>
          <input type="file" accept=".txt,text/plain" disabled={loading} onChange={(event) => { readFile(event.target.files?.[0]); event.target.value = ""; }} />
          <strong>{loading ? "Validating wordlist…" : "Choose a text file or drop it here"}</strong>
          <span>UTF-8 text · up to 10 MiB · 250,000 entries · 4 KiB per entry</span>
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        {currentWordlist ? <div className="wordlist-loaded">
          <div className="wordlist-loaded-head"><div><strong>{currentWordlist.name}</strong><p>{currentWordlist.entries.length.toLocaleString()} usable entries · {(currentWordlist.bytes / 1024).toFixed(1)} KiB</p></div><button className="secondary-button" type="button" onClick={onClear}>Remove</button></div>
          <div className="wordlist-preview"><strong>Preview</strong>{currentWordlist.entries.slice(0, 12).map((entry, index) => <code key={index}>{entry}</code>)}</div>
          <p className="tool-disclaimer">The file remains in browser memory. It is sent to the configured backend only when you create an audit job using this list.</p>
        </div> : <p className="empty-state">No wordlist imported. Nothing is uploaded or stored on the server from this screen.</p>}
      </div>
    </section>
  </section>;
}
