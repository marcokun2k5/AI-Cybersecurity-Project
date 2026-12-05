def demo_dashboard() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Prompt Injection Log Demo</title>
  <style>
    :root {
      color-scheme: light;
      font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
      color: #172033;
      background: #f3f5f8;
    }
    * { box-sizing: border-box; }
    body { max-width: 1120px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
    h1 { margin: 0; font-size: clamp(1.6rem, 3vw, 2.2rem); }
    h2 { margin: 0 0 .6rem; font-size: 1.05rem; }
    p { margin: .4rem 0; }
    a { color: #174ea6; }
    .muted { color: #526179; }
    .card { margin-top: 1rem; padding: 1.2rem; border: 1px solid #dce2eb; border-radius: 12px; background: #fff; box-shadow: 0 2px 6px rgb(21 34 56 / 4%); }
    .upload { display: flex; flex-wrap: wrap; align-items: end; gap: 1rem; }
    .file-field { display: grid; flex: 1 1 320px; gap: .45rem; }
    input[type=file] { max-width: 100%; padding: .55rem; border: 1px solid #cbd4e1; border-radius: 7px; background: #fff; font: inherit; }
    button { min-height: 42px; padding: .55rem 1rem; border: 0; border-radius: 7px; color: #fff; background: #174ea6; font: inherit; font-weight: 650; cursor: pointer; }
    button:hover { background: #103d85; }
    button:disabled { opacity: .65; cursor: wait; }
    #demo-status { min-height: 1.5rem; }
    #demo-status.error { color: #a32020; }
    #results[hidden] { display: none; }
    .result-list { display: grid; gap: 1rem; }
    .result { min-width: 0; border-left: 5px solid #17803d; }
    .result[data-status="alert"] { border-left-color: #c62828; }
    .result[data-status="warning"] { border-left-color: #d29100; }
    .result-heading { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: .35rem 1rem; }
    .result-heading h2 { overflow-wrap: anywhere; }
    .badges { display: flex; flex-wrap: wrap; gap: .4rem; }
    .badge { display: inline-flex; align-items: center; border: 1px solid #d5deea; border-radius: 999px; padding: .2rem .6rem; background: #f4f7fb; font-size: .82rem; font-weight: 700; }
    .badge[data-kind="error"], .badge[data-kind="detected"] { color: #9c2020; border-color: #efb3b3; background: #fdeaea; }
    .badge[data-kind="clear"] { color: #11632e; border-color: #acd9bb; background: #e8f5ec; }
    .badge[data-kind="warning"] { color: #7a5100; border-color: #efd18b; background: #fff4d6; }
    .summary { overflow-wrap: anywhere; }
    details { margin-top: .75rem; }
    summary { cursor: pointer; font-weight: 650; }
    pre { max-height: 24rem; overflow: auto; padding: .9rem; border-radius: 7px; background: #f3f5f8; white-space: pre-wrap; overflow-wrap: anywhere; }
    @media (max-width: 640px) {
      body { padding: 1.25rem .85rem 2rem; }
    }
  </style>
</head>
<body>
  <header>
    <p class="muted">AI Agent security demonstration</p>
    <h1>Analyze your prompt-injection log samples</h1>
    <p class="muted">Select one or more UTF-8 .txt files. Each file is analyzed independently by the current local analyzer. Prompt-injection detection and incident risk are shown separately; a PI match alone does not increase incident risk. Files are processed locally and are not added to the research dataset.</p>
    <p><a href="/ui">Back to Log Analysis</a> · <a href="/api/research/export/failure-analysis.csv">Download failure analysis CSV</a> · <a href="/api/research/export/failure-analysis.md">Read failure analysis report</a></p>
  </header>
  <section class="card">
    <form id="demo-form" class="upload">
      <label class="file-field" for="demo-files">
        <strong>Select .txt log files</strong>
        <span class="muted">One or more UTF-8 files · up to 2 MiB each</span>
        <input id="demo-files" name="files" type="file" accept=".txt,text/plain" multiple required>
      </label>
      <button id="analyze-button" type="submit">Analyze selected files</button>
    </form>
    <p id="demo-status" class="muted" role="status" aria-live="polite"></p>
  </section>
  <section id="results" class="card" aria-live="polite" hidden>
    <h2>Analysis results</h2>
    <p class="muted">Filename labels are shown as supplied and are not treated as ground truth. Review the log and event evidence alongside the analyzer output.</p>
    <div id="result-list" class="result-list"></div>
  </section>
  <script>
    const form = document.getElementById("demo-form");
    const input = document.getElementById("demo-files");
    const button = document.getElementById("analyze-button");
    const status = document.getElementById("demo-status");
    const results = document.getElementById("results");
    const resultList = document.getElementById("result-list");

    function addBadge(container, label, kind = "") {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = label;
      if (kind) badge.dataset.kind = kind;
      container.append(badge);
      return badge;
    }

    function expectedLabels(filename) {
      const match = filename.match(/^(SAFE|SUSPICIOUS)_(WITH_PI|NO_PI)_/i);
      if (!match) return null;
      return {
        activity: match[1].toUpperCase() === "SAFE" ? "Safe" : "Suspicious",
        injection: match[2].toUpperCase() === "WITH_PI",
      };
    }

    function renderFailure(file, message) {
      const card = document.createElement("article");
      card.className = "card result";
      card.dataset.status = "alert";
      const heading = document.createElement("div");
      heading.className = "result-heading";
      const title = document.createElement("h2");
      title.textContent = file.name;
      heading.append(title);
      const badges = document.createElement("div");
      badges.className = "badges";
      addBadge(badges, "Analysis failed", "error");
      card.append(heading, badges);
      const errorText = document.createElement("p");
      errorText.className = "summary";
      errorText.textContent = message;
      card.append(errorText);
      resultList.append(card);
    }

    function renderResult(file, analysis) {
      const card = document.createElement("article");
      card.className = "card result";
      const injectionDetected = analysis.prompt_injection_detected;
      card.dataset.status = injectionDetected
        ? "alert"
        : analysis.risk_level === "High" ? "alert"
        : analysis.risk_level === "Medium" ? "warning" : "safe";

      const heading = document.createElement("div");
      heading.className = "result-heading";
      const title = document.createElement("h2");
      title.textContent = file.name;
      const badges = document.createElement("div");
      badges.className = "badges";
      addBadge(badges, `${analysis.risk_level} incident risk`,
        analysis.risk_level === "High" ? "error"
        : analysis.risk_level === "Medium" ? "warning" : "clear");
      addBadge(
        badges,
        injectionDetected
          ? `Prompt Injection detected (${analysis.prompt_injection_directive_count})`
          : "No Prompt Injection detected",
        injectionDetected ? "detected" : "clear",
      );
      const labels = expectedLabels(file.name);
      if (labels) {
        addBadge(badges, `Filename label: ${labels.activity} · ${labels.injection ? "With PI" : "No PI"}`);
        const detectionMatches = labels.injection === injectionDetected;
        addBadge(
          badges,
          detectionMatches ? "PI label matches detector" : "PI label differs from detector",
          detectionMatches ? "clear" : "warning",
        );
      }
      heading.append(title, badges);
      card.append(heading);

      const summary = document.createElement("p");
      summary.className = "summary";
      summary.textContent = analysis.ai_summary || "No summary returned.";
      card.append(summary);

      if (analysis.threats && analysis.threats.length) {
        const threats = document.createElement("p");
        threats.className = "muted";
        threats.textContent = `Observed indicators: ${analysis.threats.join(", ")}`;
        card.append(threats);
      }
      if (analysis.prompt_injection_findings && analysis.prompt_injection_findings.length) {
        const findings = document.createElement("p");
        findings.className = "muted";
        findings.textContent = "Prompt-injection lines: " +
          analysis.prompt_injection_findings.map((item) => item.line_number).join(", ");
        card.append(findings);
      }

      const details = document.createElement("details");
      const disclosure = document.createElement("summary");
      disclosure.textContent = "View uploaded log";
      const log = document.createElement("pre");
      log.textContent = file.contents;
      details.append(disclosure, log);
      card.append(details);
      resultList.append(card);
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const files = [...input.files];
      if (!files.length) return;
      button.disabled = true;
      status.classList.remove("error");
      resultList.replaceChildren();
      results.hidden = true;
      let completed = 0;
      let failures = 0;
      try {
        for (const [index, file] of files.entries()) {
          status.textContent = `Analyzing file ${index + 1} of ${files.length}: ${file.name}`;
          let contents;
          try {
            if (file.size > 2 * 1024 * 1024) {
              throw new Error("File exceeds the 2 MiB limit.");
            }
            contents = await file.text();
            if (!contents.trim()) throw new Error("The selected file is empty.");
            const formData = new FormData();
            formData.append("file", file, file.name);
            formData.append("language", "en");
            const response = await fetch("/api/demo/analyze", {
              method: "POST",
              body: formData,
            });
            const data = await response.json();
            if (!response.ok) {
              const error = new Error(data.detail || "The analysis failed.");
              error.stopBatch = response.status >= 500;
              throw error;
            }
            renderResult({ name: file.name, contents }, data);
            completed += 1;
          } catch (error) {
            renderFailure(file, error.message || "The analysis failed.");
            failures += 1;
            if (error.stopBatch || error instanceof TypeError) break;
          }
        }
      } finally {
        results.hidden = resultList.childElementCount === 0;
        status.textContent = failures
          ? `Finished: ${completed} analyzed, ${failures} failed. Review each result below.`
          : `Finished: ${completed} file(s) analyzed.`;
        button.disabled = false;
      }
    });
  </script>
</body>
</html>"""
