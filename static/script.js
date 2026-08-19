const form = document.getElementById("detector-form");
const resultCard = document.getElementById("result");
const statusBadge = document.getElementById("status-badge");
const verdictText = document.getElementById("verdict-text");
const saStatus = document.getElementById("sa-status");
const mlStatus = document.getElementById("ml-status");
const headerStatus = document.getElementById("header-status");
const reasonsList = document.getElementById("reasons-list");
const saOutput = document.getElementById("sa-output");

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const formData = new FormData(form);

  statusBadge.textContent = "Analyzing";
  statusBadge.className = "status-badge";
  verdictText.textContent = "Checking the email...";
  resultCard.classList.remove("hidden");
  reasonsList.innerHTML = "";
  saOutput.textContent = "Processing...";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      body: formData,
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Unable to analyze the email.");
    }

    const reasons = data.reasons && data.reasons.length ? data.reasons : ["No phishing indicators detected."];
    const safe = data.status === "safe";

    statusBadge.textContent = safe ? "Safe" : "Suspicious";
    statusBadge.classList.add(safe ? "safe" : "danger");
    verdictText.textContent = data.verdict;

    saStatus.textContent = data.spam_assassin.flag ? "Flagged" : "Clear";
    mlStatus.textContent = data.ml_detector.flag ? "Flagged" : "Clear";
    headerStatus.textContent = data.header_issues.length ? `${data.header_issues.length} issues` : "None";

    reasonsList.innerHTML = "";
    reasons.forEach((reason) => {
      const item = document.createElement("li");
      item.textContent = reason;
      reasonsList.appendChild(item);
    });

    saOutput.textContent = data.spam_assassin.output || "No output available.";
  } catch (error) {
    statusBadge.textContent = "Error";
    statusBadge.className = "status-badge danger";
    verdictText.textContent = "Analysis failed";
    reasonsList.innerHTML = "";
    const item = document.createElement("li");
    item.textContent = error.message;
    reasonsList.appendChild(item);
    saOutput.textContent = "No output available.";
  }
});
