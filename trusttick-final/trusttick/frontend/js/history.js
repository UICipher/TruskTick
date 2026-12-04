/*
 * TrustTick — Real Payment History
 * Data comes from the backend GET /history endpoint.
 */

document.addEventListener("DOMContentLoaded", function () {

    const tableBody = document.getElementById("historyTableBody");
    const messageBox = document.getElementById("historyMessage");
    const searchInput = document.getElementById("historySearch");
    const statusFilter = document.getElementById("statusFilter");

    let allTransactions = [];

    const shopId = Session.shopId();


    // Escape text before displaying backend data in HTML.
    function safe(value) {
        return escapeHtml(value == null ? "Not available" : value);
    }


    // Format backend date and time.
    function formatDate(value) {
        if (!value) return "Not available";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return safe(value);
        }

        return date.toLocaleString();
    }


    // Convert backend risk score (0–1) into percentage.
    function formatRisk(value) {
        const score = Number(value);

        if (!Number.isFinite(score)) return "N/A";

        return Math.round(score * 100) + "%";
    }


    // Display loading state.
    function showLoading() {
        messageBox.innerHTML =
            '<div class="loading-state">Loading payment history...</div>';

        tableBody.innerHTML = "";
    }


    // Display error state.
    function showError(message) {
        messageBox.innerHTML = `
            <div class="error-state">
                <p>${safe(message)}</p>
                <button class="retry-btn" id="retryHistory">
                    Try Again
                </button>
            </div>
        `;

        tableBody.innerHTML = "";

        document.getElementById("retryHistory")
            .addEventListener("click", loadHistory);
    }


    // Display empty state.
    function showEmpty(message) {
        messageBox.innerHTML =
            `<div class="empty-state">${safe(message)}</div>`;

        tableBody.innerHTML = "";
    }


    // Get actual history records from backend.
    async function loadHistory() {

        showLoading();

        try {

            if (!shopId) {
                throw new Error("Shop ID not found. Please log in again.");
            }

            const baseUrl = CONFIG.API_BASE_URL.replace(/\/+$/, "");

            const endpoint = CONFIG.ENDPOINTS.HISTORY || "/history";

            const url = new URL(baseUrl + endpoint);

            url.searchParams.set("shop_id", shopId);
            url.searchParams.set("limit", "100");


            const response = await fetch(url.toString(), {
                method: "GET",
                headers: {
                    "Accept": "application/json"
                }
            });


            let data;

            try {
                data = await response.json();
            } catch {
                throw new Error("The server returned an invalid response.");
            }


            if (!response.ok) {

                let errorMessage = "Could not load payment history.";

                if (data.detail) {
                    errorMessage = Array.isArray(data.detail)
                        ? data.detail.map(item => item.msg || JSON.stringify(item)).join("; ")
                        : data.detail;
                }

                throw new Error(errorMessage);
            }


            if (!Array.isArray(data.items)) {
                throw new Error("Unexpected history response format.");
            }


            allTransactions = data.items;

            messageBox.innerHTML = "";

            renderTransactions();

        } catch (error) {

            console.error("History API error:", error);

            showError(error instanceof TypeError ? "Could not connect to the backend. Check whether the server is running." : (error.message || "Unable to load payment history."));
        }
    }


    // Render transaction rows.
    function renderTransactions() {

        const searchTerm = searchInput.value.trim().toLowerCase();

        const selectedStatus = statusFilter.value;


        const filteredTransactions = allTransactions.filter(function (item) {

            const matchesStatus =
                selectedStatus === "ALL" ||
                item.verdict === selectedStatus;


            const searchableText = [
                item.txn_id,
                item.sender,
                item.amount,
                item.reason,
                item.created_at,
                item.id
            ].join(" ").toLowerCase();


            const matchesSearch = searchableText.includes(searchTerm);


            return matchesStatus && matchesSearch;

        });


        if (allTransactions.length === 0) {
            showEmpty("No payment history is available for this shop yet.");
            return;
        }


        if (filteredTransactions.length === 0) {
            showEmpty("No transactions match your search or selected filter.");
            return;
        }


        messageBox.innerHTML = "";


        tableBody.innerHTML = filteredTransactions.map(function (item) {

            const verdict = String(item.verdict || "").toUpperCase();

            const statusClass =
                verdict === "REAL" ? "status-real" :
                verdict === "SUSPICIOUS" ? "status-suspicious" :
                verdict === "FAKE" ? "status-fake" : "";


            const transactionId = item.txn_id || ("Record #" + item.id);


            return `
                <tr>
                    <td>${safe(transactionId)}</td>

                    <td>${formatDate(item.created_at)}</td>

                    <td>${safe(item.sender)}</td>

                    <td>${item.amount == null ? "Not available" : safe(item.amount)}</td>

                    <td>
                        <span class="status-badge ${statusClass}">
                            ${safe(verdict)}
                        </span>
                    </td>

                    <td>${formatRisk(item.risk_score)}</td>

                    <td>
                        <button
                            class="view-btn"
                            data-record-id="${safe(item.id)}"
                            type="button"
                        >
                            View
                        </button>
                    </td>
                </tr>
            `;

        }).join("");


        // Attach View button events.
        tableBody.querySelectorAll(".view-btn").forEach(function (button) {

            button.addEventListener("click", function () {

                const recordId = button.dataset.recordId;

                const transaction = filteredTransactions.find(
                    item => String(item.id) === String(recordId)
                );

                if (transaction) {
                    showDetails(button.closest("tr"), transaction);
                }

            });

        });

    }


    // Show complete transaction details.
    function showDetails(mainRow, item) {

        const existingRow = mainRow.nextElementSibling;

        if (existingRow && existingRow.classList.contains("details-row")) {
            existingRow.remove();
            return;
        }


        const detailsRow = document.createElement("tr");

        detailsRow.className = "details-row";


        const steps = Array.isArray(item.steps) ? item.steps : [];


        const stepsHTML = steps.length
            ? steps.map(function (step) {

                return `
                    <div class="step-item">
                        <strong>${safe(step.agent)}</strong>
                        <span> — ${safe(step.status)}</span>
                        <p>${safe(step.detail)}</p>
                    </div>
                `;

            }).join("")
            : "<p>No pipeline steps available.</p>";


        detailsRow.innerHTML = `
            <td colspan="7">

                <div class="details-content">

                    <h3>Transaction Details</h3>

                    <p>
                        <strong>Record ID:</strong>
                        ${safe(item.id)}
                    </p>

                    <p>
                        <strong>Transaction ID:</strong>
                        ${safe(item.txn_id)}
                    </p>

                    <p>
                        <strong>Amount:</strong>
                        ${item.amount == null ? "Not available" : safe(item.amount)}
                    </p>

                    <p>
                        <strong>Sender:</strong>
                        ${safe(item.sender)}
                    </p>

                    <p>
                        <strong>Date & Time:</strong>
                        ${formatDate(item.created_at)}
                    </p>

                    <p>
                        <strong>Verdict:</strong>
                        ${safe(item.verdict)}
                    </p>

                    <p>
                        <strong>Risk Score:</strong>
                        ${formatRisk(item.risk_score)}
                    </p>

                    <p>
                        <strong>Reason:</strong>
                        ${safe(item.reason)}
                    </p>

                    <br>

                    <h3>Verification Pipeline</h3>

                    ${stepsHTML}

                </div>

            </td>
        `;


        mainRow.after(detailsRow);
    }


    // Search and filter events.
    searchInput.addEventListener("input", renderTransactions);

    statusFilter.addEventListener("change", renderTransactions);


    // Start loading actual history.
    loadHistory();

});