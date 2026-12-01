(function () {
  document.addEventListener("DOMContentLoaded", function () {
    const quickFilter = document.getElementById("quickLogFilter");
    const tableBody = document.getElementById("logsTableBody");
    if (!quickFilter || !tableBody) return;

    quickFilter.addEventListener("input", function () {
      const term = quickFilter.value.trim().toLowerCase();
      const rows = tableBody.querySelectorAll("tr");
      rows.forEach((row) => {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(term) ? "" : "none";
      });
    });
  });
})();
