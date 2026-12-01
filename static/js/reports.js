(function () {
  function drawBarChart(canvas, items, labelKey, valueKey, color) {
    if (!canvas || !items) return;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(300, rect.width * dpr);
    canvas.height = Math.max(210, rect.height * dpr);
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    ctx.clearRect(0, 0, w, h);

    if (items.length === 0) {
      ctx.fillStyle = "#94a3b8";
      ctx.font = "13px Inter, sans-serif";
      ctx.fillText("No records for selected range.", 20, h / 2);
      return;
    }

    const maxVal = Math.max(1, ...items.map((i) => i[valueKey] || 0));
    const padLeft = 135;
    const padRight = 40;
    const barAreaW = Math.max(80, w - padLeft - padRight);
    const rowH = Math.min(34, (h - 20) / items.length);

    ctx.font = "12px Inter, sans-serif";
    items.forEach((item, idx) => {
      const y = 12 + idx * rowH;
      const val = item[valueKey] || 0;
      const barW = (val / maxVal) * barAreaW;

      ctx.fillStyle = "#cbd5e1";
      const label = String(item[labelKey] || "Unknown").slice(0, 18);
      ctx.fillText(label, 8, y + 16);

      ctx.fillStyle = "rgba(148, 163, 184, 0.12)";
      ctx.fillRect(padLeft, y + 5, barAreaW, 14);

      ctx.fillStyle = color;
      ctx.fillRect(padLeft, y + 5, Math.max(4, barW), 14);

      ctx.fillStyle = "#f1f5f9";
      ctx.fillText(String(val), padLeft + barW + 8, y + 16);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const locCanvas = document.getElementById("locationsChartCanvas");
    const locDataEl = document.getElementById("locationsData");
    if (locCanvas && locDataEl) {
      const locItems = JSON.parse(locDataEl.textContent || "[]");
      drawBarChart(locCanvas, locItems, "location", "count", "#38bdf8");
      window.addEventListener("resize", () =>
        drawBarChart(locCanvas, locItems, "location", "count", "#38bdf8")
      );
    }

    const ruleCanvas = document.getElementById("rulesChartCanvas");
    const ruleDataEl = document.getElementById("rulesData");
    if (ruleCanvas && ruleDataEl) {
      const ruleItems = JSON.parse(ruleDataEl.textContent || "[]");
      drawBarChart(ruleCanvas, ruleItems, "rule_name", "count", "#f97316");
      window.addEventListener("resize", () =>
        drawBarChart(ruleCanvas, ruleItems, "rule_name", "count", "#f97316")
      );
    }
  });
})();
