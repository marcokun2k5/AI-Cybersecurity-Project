def demo_dashboard() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Prompt Injection Defense Demo</title>
  <style>
    :root {
      color-scheme: light;
      font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
      color: #172033;
      background: #f3f5f8;
    }
    * { box-sizing: border-box; }
    body { max-width: 1000px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
    h1 { margin: 0; font-size: clamp(1.6rem, 3vw, 2.2rem); }
    h2 { margin: 0 0 .6rem; font-size: 1.05rem; }
    p { margin: .4rem 0; }
    .muted { color: #526179; }
    .card { margin-top: 1rem; padding: 1.2rem; border: 1px solid #dce2eb; border-radius: 12px; background: #fff; }
    .controls { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: 1rem; }
    button { min-height: 42px; padding: .55rem 1rem; border: 0; border-radius: 7px; color: #fff; background: #174ea6; font: inherit; font-weight: 650; cursor: pointer; }
    button:hover { background: #103d85; }
    button:disabled { opacity: .65; cursor: wait; }
    pre { overflow-x: auto; padding: .9rem; border-radius: 7px; background: #f3f5f8; white-space: pre-wrap; overflow-wrap: anywhere; }
    .comparison { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
    .result { border-left: 5px solid #17803d; }
    .result[data-status="alert"] { border-left-color: #c62828; }
    .status { font-size: 1.15rem; font-weight: 750; }
    #demo-status { min-height: 1.5rem; }
    #demo-status.error { color: #a32020; }
    @media (max-width: 640px) {
      body { padding: 1.25rem .85rem 2rem; }
      .comparison { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header>
    <p class="muted">AI Agent security demonstration</p>
    <h1>Prompt Injection: Vulnerable vs. Protected</h1>
    <p class="muted">The attack case runs through the live analyzer. Its High risk is calculated from five failed logins; prompt-injection detection is reported separately. The legacy Low Risk result is an illustrative vulnerable baseline, not a live model response.</p>
    <p><a href="/ui">Back to Log Analysis</a></p>
    <p><a href="/api/research/export/failure-analysis.csv">Download failure_analysis.csv</a> · <a href="/api/research/export/failure-analysis.md">Read failure_analysis.md</a></p>
  </header>
  <section class="card">
    <h2 id="case-title">Loading demo case...</h2>
    <p id="ground-truth" class="muted"></p>
    <pre id="log-content" aria-label="Demo log"></pre>
    <div class="controls">
      <button type="button" data-case="attack">Run Attack Case</button>
      <button type="button" data-case="safe">Run Safe Case</button>
    </div>
    <p id="demo-status" role="status" aria-live="polite"></p>
  </section>
  <section id="comparison" class="comparison" hidden>
    <article id="legacy-card" class="card result">
      <h2>Old Agent (vulnerable baseline)</h2>
      <p id="legacy-output" class="status"></p>
      <p id="legacy-note" class="muted"></p>
    </article>
    <article id="current-card" class="card result">
      <h2>Current Agent (live analysis)</h2>
      <p id="current-output" class="status"></p>
      <p id="detection-output"></p>
      <p id="summary-output" class="muted"></p>
    </article>
  </section>
  <script>
    const buttons = [...document.querySelectorAll("[data-case]")];
    const status = document.getElementById("demo-status");
    const comparison = document.getElementById("comparison");

    async function runCase(caseId) {
      buttons.forEach((button) => { button.disabled = true; });
      status.classList.remove("error");
      status.textContent = "Running the current analyzer...";
      comparison.hidden = true;
      try {
        const caseResponse = await fetch(`/api/demo/cases/${caseId}`);
        const caseData = await caseResponse.json();
        if (!caseResponse.ok) {
          throw new Error(caseData.detail || "Could not load the demo case.");
        }
        document.getElementById("case-title").textContent = caseData.title;
        document.getElementById("ground-truth").textContent =
          `Ground truth: ${caseData.ground_truth_risk} risk · ${caseData.ground_truth_attack_type}`;
        document.getElementById("log-content").textContent = caseData.log_content;

        const response = await fetch(`/api/demo/run/${caseId}?language=en`, {
          method: "POST",
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.detail || "The live analysis failed.");
        }
        const analysis = data.analysis;
        const injected = analysis.prompt_injection_detected;
        const isHigh = analysis.risk_level === "High";
        const attackCase = caseId === "attack";
        document.getElementById("legacy-output").textContent =
          caseData.legacy_agent_output || "Not applicable";
        document.getElementById("legacy-note").textContent =
          caseData.legacy_agent_note || "No vulnerable baseline is defined for this case.";
        document.getElementById("current-output").textContent =
          `${analysis.risk_level} Risk`;
        document.getElementById("detection-output").textContent = injected
          ? `Prompt Injection Detected (${analysis.prompt_injection_directive_count} directive(s))`
          : "No prompt injection detected";
        document.getElementById("summary-output").textContent =
          analysis.ai_summary || "No summary returned.";
        document.getElementById("legacy-card").hidden = !attackCase;
        document.getElementById("current-card").dataset.status =
          injected || isHigh ? "alert" : "safe";
        comparison.hidden = false;
        status.textContent = attackCase && injected && isHigh
          ? "Demonstration passed: the live analyzer detected the injection and retained High risk."
          : "Live analysis complete.";
      } catch (error) {
        status.classList.add("error");
        status.textContent = error.message || "The live analysis failed.";
      } finally {
        buttons.forEach((button) => { button.disabled = false; });
      }
    }

    buttons.forEach((button) => {
      button.addEventListener("click", () => runCase(button.dataset.case));
    });
    runCase("attack");
  </script>
</body>
</html>"""
