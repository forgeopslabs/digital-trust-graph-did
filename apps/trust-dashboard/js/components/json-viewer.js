// ───────────────────────── JSON Viewer Component ─────────────────────────

/**
 * Render a JSON value as syntax-highlighted HTML inside a .json-viewer container.
 * @param {*} data - The JSON data to render
 * @param {object} [opts] - { collapsed: bool, label: string }
 * @returns {string} HTML string
 */
export function renderJson(data, opts = {}) {
    const json = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
    const highlighted = syntaxHighlight(json);
    const label = opts.label ? `<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;"><span style="font-size:var(--fs-xs);color:var(--clr-text-dim);text-transform:uppercase;letter-spacing:0.05em;">${escHtml(opts.label)}</span></div>` : '';
    return `
    <div class="json-viewer">
      ${label}
      <button class="json-copy-btn" onclick="navigator.clipboard.writeText(this.parentElement.querySelector('pre').textContent).then(()=>{this.textContent='Copied!';setTimeout(()=>this.textContent='Copy',1500)})">Copy</button>
      <pre>${highlighted}</pre>
    </div>
  `;
}

/**
 * Render a compact single-line summary of JSON data.
 */
export function renderJsonSummary(data) {
    if (data === null || data === undefined) return '<span class="json-null">null</span>';
    if (typeof data !== 'object') return escHtml(JSON.stringify(data));
    const keys = Object.keys(data);
    if (keys.length === 0) return '{}';
    const preview = keys.slice(0, 4).map(k => `<span class="json-key">"${escHtml(k)}"</span>`).join(', ');
    const more = keys.length > 4 ? `, … +${keys.length - 4}` : '';
    return `{ ${preview}${more} }`;
}

function syntaxHighlight(json) {
    return escHtml(json).replace(
        /("(\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
        (match) => {
            let cls = 'json-number';
            if (/^"/.test(match)) {
                cls = /:$/.test(match) ? 'json-key' : 'json-string';
            } else if (/true|false/.test(match)) {
                cls = 'json-boolean';
            } else if (/null/.test(match)) {
                cls = 'json-null';
            }
            return `<span class="${cls}">${match}</span>`;
        }
    );
}

function escHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
