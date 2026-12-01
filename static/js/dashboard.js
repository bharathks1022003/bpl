(function () {
  function drawTrendChart(canvas, series) {
    if (!canvas || !series) return;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(320, rect.width * dpr);
    canvas.height = Math.max(200, rect.height * dpr);
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const pad = { top: 24, right: 20, bottom: 34, left: 38 };
    const plotW = w - pad.left - pad.right;
    const plotH = h - pad.top - pad.bottom;

    ctx.clearRect(0, 0, w, h);

    if (series.length === 0) {
      ctx.fillStyle = "#94a3b8";
      ctx.font = "13px Inter, sans-serif";
      ctx.fillText("No telemetry recorded in this window.", pad.left, h / 2);
      return;
    }

    const maxVal = Math.max(
      4,
      ...series.map((d) => Math.max(d.total || 0, d.success || 0, d.failed || 0))
    );

    // Gridlines
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    ctx.font = "11px Inter, sans-serif";
    ctx.fillStyle = "#64748b";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (plotH * i) / 4;
      const val = Math.round(maxVal - (maxVal * i) / 4);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(w - pad.right, y);
      ctx.stroke();
      ctx.fillText(String(val), 8, y + 4);
    }

    const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW / 2;

    function drawLine(key, color, fillAlpha) {
      ctx.beginPath();
      series.forEach((d, idx) => {
        const x = pad.left + (series.length === 1 ? plotW / 2 : idx * stepX);
        const y = pad.top + plotH - ((d[key] || 0) / maxVal) * plotH;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2.4;
      ctx.stroke();

      if (fillAlpha > 0 && series.length > 1) {
        ctx.lineTo(pad.left + (series.length - 1) * stepX, pad.top + plotH);
        ctx.lineTo(pad.left, pad.top + plotH);
        ctx.closePath();
        ctx.fillStyle = fillAlpha;
        ctx.fill();
      }

      series.forEach((d, idx) => {
        const x = pad.left + (series.length === 1 ? plotW / 2 : idx * stepX);
        const y = pad.top + plotH - ((d[key] || 0) / maxVal) * plotH;
        ctx.beginPath();
        ctx.arc(x, y, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
      });
    }

    drawLine("success", "#10b981", "rgba(16, 185, 129, 0.10)");
    drawLine("failed", "#ef4444", "rgba(239, 68, 68, 0.08)");
    drawLine("suspicious", "#f59e0b", 0);

    // X labels
    ctx.fillStyle = "#94a3b8";
    ctx.font = "11px Inter, sans-serif";
    series.forEach((d, idx) => {
      const x = pad.left + (series.length === 1 ? plotW / 2 : idx * stepX);
      const label = (d.day || "").slice(5);
      ctx.fillText(label, x - 14, h - 10);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const canvas = document.getElementById("loginTrendCanvas");
    const dataEl = document.getElementById("trendSeriesData");
    if (canvas && dataEl) {
      try {
        const series = JSON.parse(dataEl.textContent || "[]");
        drawTrendChart(canvas, series);
        window.addEventListener("resize", () => drawTrendChart(canvas, series));
      } catch (e) {
        console.error("Chart render error:", e);
      }
    }

    const simForm = document.getElementById("simulateLoginForm");
    const simResult = document.getElementById("simulateResult");
    if (simForm && simResult) {
      simForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        const formData = new FormData(simForm);
        const payload = Object.fromEntries(formData.entries());
        simResult.textContent = "Running detection engine...";
        try {
          const resp = await fetch("/api/simulate-login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (data.ok) {
            const r = data.result;
            simResult.innerHTML =
              `Logged event #${r.log_id} &mdash; Risk Score: <strong>${r.risk_score}</strong> ` +
              (r.is_suspicious
                ? `<span class="badge badge-critical">Suspicious Flagged</span>`
                : `<span class="badge badge-success">Normal</span>`) +
              (r.account_locked ? ` <span class="badge badge-locked">Account Locked</span>` : "") +
              ` <a href="/dashboard" style="margin-left:8px;">Refresh Dashboard</a>`;
          }
        } catch (err) {
          simResult.textContent = "Simulation failed: " + err.message;
        }
      });
    }
  });
})();
