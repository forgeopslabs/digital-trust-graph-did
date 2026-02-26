// ───────────────────────── Flow Stepper Component ─────────────────────────

/**
 * Create a flow stepper that visualizes protocol steps.
 * @param {string} containerId - DOM id to render into
 * @param {Array<{title: string, spec?: string, description?: string}>} steps
 * @returns {{ setActive, setComplete, setError, setBody, reset }}
 */
export function createFlowStepper(containerId, steps) {
    const container = document.getElementById(containerId);
    if (!container) throw new Error(`Container #${containerId} not found`);

    container.innerHTML = `
    <div class="flow-stepper">
      ${steps.map((step, i) => `
        <div class="flow-step" id="${containerId}-step-${i}" data-step="${i}">
          <div class="flow-step-indicator">
            <div class="flow-step-number">${i + 1}</div>
            <div class="flow-step-line"></div>
          </div>
          <div class="flow-step-content">
            <div class="flow-step-header">
              <span class="flow-step-title">${escHtml(step.title)}</span>
              ${step.spec ? `<span class="flow-step-spec">${escHtml(step.spec)}</span>` : ''}
              <span class="flow-step-timing" id="${containerId}-timing-${i}"></span>
            </div>
            ${step.description ? `<p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-2);">${escHtml(step.description)}</p>` : ''}
            <div class="flow-step-body" id="${containerId}-body-${i}"></div>
          </div>
        </div>
      `).join('')}
    </div>
  `;

    return {
        setActive(stepIndex) {
            const el = document.getElementById(`${containerId}-step-${stepIndex}`);
            if (el) {
                el.className = 'flow-step active';
                el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        },
        setComplete(stepIndex, timingMs) {
            const el = document.getElementById(`${containerId}-step-${stepIndex}`);
            if (el) el.className = 'flow-step complete';
            if (timingMs !== undefined) {
                const t = document.getElementById(`${containerId}-timing-${stepIndex}`);
                if (t) t.textContent = `${timingMs}ms`;
            }
        },
        setError(stepIndex, errorMsg) {
            const el = document.getElementById(`${containerId}-step-${stepIndex}`);
            if (el) el.className = 'flow-step error';
            if (errorMsg) {
                const body = document.getElementById(`${containerId}-body-${stepIndex}`);
                if (body) body.innerHTML = `<div style="color:var(--clr-error);font-size:var(--fs-sm);padding:var(--sp-2);">${escHtml(errorMsg)}</div>`;
            }
        },
        setBody(stepIndex, html) {
            const body = document.getElementById(`${containerId}-body-${stepIndex}`);
            if (body) body.innerHTML = html;
        },
        reset() {
            steps.forEach((_, i) => {
                const el = document.getElementById(`${containerId}-step-${i}`);
                if (el) el.className = 'flow-step';
                const body = document.getElementById(`${containerId}-body-${i}`);
                if (body) body.innerHTML = '';
                const t = document.getElementById(`${containerId}-timing-${i}`);
                if (t) t.textContent = '';
            });
        },
    };
}

function escHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
