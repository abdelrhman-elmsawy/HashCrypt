import React, { useState } from "react";

const RULES = [
  { value: "capitalize", label: "Capitalize" },
  { value: "upper", label: "Uppercase" },
  { value: "lower", label: "Lowercase" },
  { value: "leetspeak", label: "Leetspeak" },
  { value: "append-digits", label: "Append 00–99" },
  { value: "append-years", label: "Append 2000–2030" },
  { value: "all", label: "All rules" }
];

const MAX_WORDS = 10000;
const MAX_INPUT_BYTES = 1024 * 1024;
const MAX_WORD_BYTES = 256;
const MAX_CANDIDATES = 50000;
const PREVIEW_LIMIT = 40;

function readWords(value) {
  return value.replace(/\r\n/g, "\n").replace(/\r/g, "\n")
    .split("\n").filter((word) => word.trim().length > 0);
}

export default function MutationWorkspace({ adapter, backendLoading, backendError, onUseCandidates }) {
  const [source, setSource] = useState("");
  const [selectedRules, setSelectedRules] = useState(["capitalize"]);
  const [maxCandidates, setMaxCandidates] = useState("10000");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const updateRule = (rule) => {
    setSelectedRules((current) => {
      if (rule === "all") return current.includes("all") ? [] : ["all"];
      const withoutAll = current.filter((value) => value !== "all");
      return withoutAll.includes(rule)
        ? withoutAll.filter((value) => value !== rule)
        : [...withoutAll, rule];
    });
    setResult(null);
    setError("");
  };

  const expand = async (event) => {
    event.preventDefault();
    if (!adapter) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const words = readWords(source);
      if (words.length < 1) throw new Error("Enter at least one non-empty word, one per line.");
      if (words.length > MAX_WORDS) throw new Error("A mutation request can contain at most 10,000 words.");
      const encoder = new TextEncoder();
      let totalBytes = 0;
      for (const word of words) {
        const bytes = encoder.encode(word).length;
        if (bytes > MAX_WORD_BYTES) throw new Error("Each input word must be 256 UTF-8 bytes or smaller.");
        totalBytes += bytes;
        if (totalBytes > MAX_INPUT_BYTES) throw new Error("Total input word data must not exceed 1 MiB.");
      }
      if (!selectedRules.length) throw new Error("Select at least one mutation rule.");
      const budget = Number(maxCandidates);
      if (!Number.isInteger(budget) || budget < 1 || budget > MAX_CANDIDATES) {
        throw new Error("Maximum generated candidates must be between 1 and 50,000.");
      }
      const expanded = await adapter.mutate(words, selectedRules, budget);
      setResult({ ...expanded, inputCount: words.length });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Mutation expansion failed.");
    } finally {
      setBusy(false);
    }
  };

  const useGeneratedCandidates = () => {
    if (!result || typeof onUseCandidates !== "function") return;
    onUseCandidates(result.candidates);
    document.getElementById("audit-jobs")?.scrollIntoView({ behavior: "auto", block: "start" });
  };

  const blocked = !adapter || backendLoading || Boolean(backendError);

  return <section className="mutation-workspace" id="mutation" aria-labelledby="mutation-heading">
    <div className="section-heading">
      <div>
        <div className="eyebrow">CANDIDATE PREPARATION</div>
        <h2 id="mutation-heading">Mutation</h2>
        <p>Expand a word list with bounded, deterministic transformations, then pass the result to an audit job.</p>
      </div>
    </div>
    <section className="panel" aria-labelledby="mutation-form-heading">
      <div className="panel-head"><h2 id="mutation-form-heading">Candidate expansion</h2><span className="tag">Shared v1 API</span></div>
      <div className="panel-body">
        <form className="tool-form" onSubmit={expand}>
          <label htmlFor="mutation-words">Input words <span className="optional-label">One per line</span></label>
          <textarea
            id="mutation-words"
            rows="6"
            value={source}
            onChange={(event) => { setSource(event.target.value); setResult(null); setError(""); }}
            maxLength={1048576}
            placeholder={"dragon\nletmein\nexample"}
            aria-describedby="mutation-input-help"
            required
          />
          <p className="tool-disclaimer" id="mutation-input-help">Maximum 10,000 words, 256 UTF-8 bytes per word, and 1 MiB total input. Empty lines are ignored.</p>

          <fieldset className="mutation-rules">
            <legend>Mutation rules</legend>
            <div className="mutation-rule-grid">
              {RULES.map((rule) => <label className="mutation-rule" key={rule.value}>
                <input
                  type="checkbox"
                  checked={selectedRules.includes(rule.value)}
                  onChange={() => updateRule(rule.value)}
                  disabled={busy || blocked}
                />
                <span>{rule.label}</span>
              </label>)}
            </div>
          </fieldset>

          <div className="mutation-budget">
            <label htmlFor="mutation-max-candidates">Maximum generated candidates</label>
            <input
              id="mutation-max-candidates"
              type="number"
              min="1"
              max={MAX_CANDIDATES}
              step="1"
              value={maxCandidates}
              onChange={(event) => { setMaxCandidates(event.target.value); setResult(null); setError(""); }}
              required
            />
            <p className="tool-disclaimer">Hard server limit: 50,000 unique candidates and 8 MiB of output.</p>
          </div>

          <button className="refresh-button" type="submit" disabled={blocked || busy || !source.trim() || !selectedRules.length}>
            {busy ? "Expanding candidates…" : "Expand candidates"}
          </button>
        </form>

        {error && <p className="form-error" role="alert">{error}</p>}
        {result && <section className="mutation-result" aria-labelledby="mutation-result-heading">
          <div className="mutation-result-head">
            <div>
              <h3 id="mutation-result-heading">Generated candidates</h3>
              <p className="success-message" role="status">Generated {result.candidate_count.toLocaleString()} unique candidates from {result.inputCount.toLocaleString()} input words.</p>
            </div>
            <span className="tag">{result.candidate_count.toLocaleString()} total</span>
          </div>
          <ol className="mutation-preview">
            {result.candidates.slice(0, PREVIEW_LIMIT).map((candidate, index) => <li key={index}><code>{candidate}</code></li>)}
          </ol>
          {result.candidate_count > PREVIEW_LIMIT && <p className="tool-disclaimer">Showing the first {PREVIEW_LIMIT} candidates. The full result remains available for the audit job.</p>}
          <button className="primary-button" type="button" onClick={useGeneratedCandidates} disabled={!onUseCandidates || busy}>
            Use generated candidates in audit job
          </button>
        </section>}
      </div>
    </section>
  </section>;
}
