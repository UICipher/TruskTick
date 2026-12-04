/*
 * TrustTick — Reports & Analytics
 * Data comes from GET /report and GET /history.
 */

document.addEventListener("DOMContentLoaded", function () {

    const rangeSelect = document.getElementById("reportRange");

    const messageBox = document.getElementById("reportMessage");

    const totalChecked = document.getElementById("totalChecked");
    const realCount = document.getElementById("realCount");
    const suspiciousCount = document.getElementById("suspiciousCount");
    const fakeCount = document.getElementById("fakeCount");
    const moneySaved = document.getElementById("moneySaved");

    const distributionChart = document.getElementById("distributionChart");
    const flaggedChart = document.getElementById("flaggedChart");

    const repeatPatterns = document.getElementById("repeatPatterns");
    const estimateNote = document.getElementById("estimateNote");
    const generatedAt = document.getElementById("generatedAt");

    const shopId = Session.shopId();


    // Safely display backend text.
    function safe(value) {
        return escapeHtml(value == null ? "" : value);
    }


    // Display date and time.
    function formatDate(value) {

        if (!value) return "Not available";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return safe(value);
        }

        return date.toLocaleString();

    }


    // Format amount in PKR.
    function formatMoney(value) {

        const amount = Number(value);

        if (!Number.isFinite(amount)) {
            return "PKR 0";
        }

        return "PKR " + amount.toLocaleString("en-PK", {
            maximumFractionDigits: 2
        });

    }


    // Loading state.
    function showLoading() {

        messageBox.innerHTML = `
            <div class="report-loading">
                Loading your analytics and reports...
            </div>
        `;

        totalChecked.textContent = "—";
        realCount.textContent = "—";
        suspiciousCount.textContent = "—";
        fakeCount.textContent = "—";
        moneySaved.textContent = "—";

        distributionChart.innerHTML = `
            <div class="report-loading">
                Loading transaction distribution...
            </div>
        `;

        flaggedChart.innerHTML = `
            <div class="report-loading">
                Loading flagged attempts...
            </div>
        `;

        repeatPatterns.innerHTML =
            "<li>Loading report information...</li>";

        estimateNote.textContent = "";
        generatedAt.textContent = "";

    }


    // Error state.
    function showError(message) {

        messageBox.innerHTML = `
            <div class="report-error">
                <p>${safe(message)}</p>

                <button
                    class="btn btn-primary retry-button"
                    id="retryReports"
                    type="button"
                >
                    Try Again
                </button>
            </div>
        `;

        document.getElementById("retryReports")
            .addEventListener("click", loadReports);

    }


    // Make API request and parse the response.
    async function getApiData(path, parameters) {

        const baseUrl = CONFIG.API_BASE_URL.replace(/\/+$/, "");

        const url = new URL(
            baseUrl + path,
            window.location.href
        );

        Object.entries(parameters).forEach(function ([key, value]) {
            url.searchParams.set(key, value);
        });


        const controller = new AbortController();

        const timeout = setTimeout(function () {
            controller.abort();
        }, CONFIG.REQUEST_TIMEOUT_MS || 90000);


        let response;

        try {

            response = await fetch(url.toString(), {
                method: "GET",
                headers: {
                    "Accept": "application/json"
                },
                cache: "no-store",
                signal: controller.signal
            });

        } catch (error) {

            if (error.name === "AbortError") {
                throw new Error("The server took too long to respond.");
            }

            throw new Error(
                "Could not connect to the backend. Check whether the server is running."
            );

        } finally {

            clearTimeout(timeout);

        }


        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error("The backend returned an invalid response.");
        }


        if (!response.ok) {

            let errorMessage = "Request failed (HTTP " + response.status + ").";

            if (data.detail) {

                errorMessage = Array.isArray(data.detail)
                    ? data.detail.map(function (item) {
                        return item.msg || JSON.stringify(item);
                    }).join("; ")
                    : data.detail;

            }

            throw new Error(errorMessage);

        }


        return data;

    }


    // Keep only transactions within the selected day/week period.
    function filterHistoryByRange(items, range) {

        const days = range === "day" ? 1 : 7;

        const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;

        return items.filter(function (item) {

            const timestamp = new Date(item.created_at).getTime();

            return Number.isFinite(timestamp) && timestamp >= cutoff;

        });

    }


    // Calculate REAL, SUSPICIOUS and FAKE counts from returned History records.
    function calculateDistribution(items) {

        return {

            real: items.filter(item => item.verdict === "REAL").length,

            suspicious: items.filter(
                item => item.verdict === "SUSPICIOUS"
            ).length,

            fake: items.filter(item => item.verdict === "FAKE").length

        };

    }


    // Draw the transaction donut chart.
    function renderDistributionChart(counts) {

        const real = counts.real;
        const suspicious = counts.suspicious;
        const fake = counts.fake;

        const total = real + suspicious + fake;


        if (total === 0) {

            distributionChart.innerHTML = `
                <div class="report-empty">
                    No transactions found in this period.
                </div>
            `;

            return;

        }


        const realPercent = real / total * 100;

        const suspiciousPercent = suspicious / total * 100;

        const fakePercent = fake / total * 100;


        const realEnd = realPercent;

        const suspiciousEnd = realPercent + suspiciousPercent;


        const gradient = `
            conic-gradient(
                var(--success) 0% ${realEnd}%,
                var(--warning) ${realEnd}% ${suspiciousEnd}%,
                var(--danger) ${suspiciousEnd}% 100%
            )
        `;


        distributionChart.innerHTML = `

            <div
                class="donut-chart"
                style="background: ${gradient};"
                role="img"
                aria-label="Transaction distribution: ${real} real, ${suspicious} suspicious and ${fake} fake."
            >

                <div class="donut-inner">

                    <strong>${total}</strong>

                    <span>Transactions</span>

                </div>

            </div>


            <div class="chart-legend">

                <div class="legend-item">
                    <span class="legend-dot legend-real"></span>
                    REAL: ${real} (${realPercent.toFixed(1)}%)
                </div>

                <div class="legend-item">
                    <span class="legend-dot legend-suspicious"></span>
                    SUSPICIOUS: ${suspicious} (${suspiciousPercent.toFixed(1)}%)
                </div>

                <div class="legend-item">
                    <span class="legend-dot legend-fake"></span>
                    FAKE: ${fake} (${fakePercent.toFixed(1)}%)
                </div>

            </div>

        `;

    }


    // Draw the flagged-attempts bar chart using /report counts.
    function renderFlaggedChart(report) {

        const suspicious = Number(report.suspicious_count) || 0;

        const fake = Number(report.fake_count) || 0;

        const maximum = Math.max(suspicious, fake, 1);


        const suspiciousWidth = suspicious / maximum * 100;

        const fakeWidth = fake / maximum * 100;


        if (suspicious === 0 && fake === 0) {

            flaggedChart.innerHTML = `
                <div class="report-empty">
                    No flagged attempts in this period.
                </div>
            `;

            return;

        }


        flaggedChart.innerHTML = `

            <div class="bar-row">

                <div class="bar-info">
                    <span>SUSPICIOUS</span>
                    <strong>${suspicious}</strong>
                </div>

                <div class="bar-track">

                    <div
                        class="bar-fill bar-suspicious"
                        style="width: ${suspiciousWidth}%"
                    ></div>

                </div>

            </div>


            <div class="bar-row">

                <div class="bar-info">
                    <span>FAKE</span>
                    <strong>${fake}</strong>
                </div>

                <div class="bar-track">

                    <div
                        class="bar-fill bar-fake"
                        style="width: ${fakeWidth}%"
                    ></div>

                </div>

            </div>

        `;

    }


    // Display the repeated fraud patterns supplied by the backend.
    function renderPatterns(patterns) {

        if (!Array.isArray(patterns) || patterns.length === 0) {

            repeatPatterns.innerHTML =
                "<li>No repeated fraud patterns reported in this period.</li>";

            return;

        }


        repeatPatterns.innerHTML = patterns.map(function (pattern) {

            return `<li>${safe(pattern)}</li>`;

        }).join("");

    }


    // Load both endpoints.
    async function loadReports() {

        showLoading();


        try {

            if (!shopId) {
                throw new Error("Shop ID not found. Please log in again.");
            }


            const range = rangeSelect.value;

            const historyEndpoint = CONFIG.ENDPOINTS.HISTORY || "/history";

            const reportEndpoint = CONFIG.ENDPOINTS.REPORT || "/report";


            const [historyData, reportData] = await Promise.all([

                getApiData(historyEndpoint, {
                    shop_id: shopId,
                    limit: "100"
                }),

                getApiData(reportEndpoint, {
                    shop_id: shopId,
                    range: range
                })

            ]);


            if (!Array.isArray(historyData.items)) {
                throw new Error("Unexpected History API response format.");
            }


            if (
                !Array.isArray(reportData.repeat_patterns) ||
                reportData.fake_count === undefined ||
                reportData.suspicious_count === undefined
            ) {
                throw new Error("Unexpected Reports API response format.");
            }


            // Filter history according to the selected report period.
            const periodItems = filterHistoryByRange(
                historyData.items,
                range
            );


            // Calculate total and REAL from History.
            const total = periodItems.length;

            const distribution = calculateDistribution(periodItems);


            totalChecked.textContent = total;

            realCount.textContent = distribution.real;


            // These statistics come from the Reports endpoint.
            suspiciousCount.textContent = reportData.suspicious_count;

            fakeCount.textContent = reportData.fake_count;


            moneySaved.textContent = formatMoney(reportData.money_saved);


            // Charts.
            renderDistributionChart(distribution);

            renderFlaggedChart(reportData);


            // Security summary.
            renderPatterns(reportData.repeat_patterns);


            estimateNote.textContent =
                reportData.estimate_note || "";


            generatedAt.textContent =
                "Report generated: " + formatDate(reportData.generated_at);


            messageBox.innerHTML = "";


            // Empty state when there are no records and no flagged attempts.
            if (
                total === 0 &&
                Number(reportData.flagged_attempts) === 0
            ) {

                messageBox.innerHTML = `
                    <div class="report-empty">
                        No payment activity found for the selected period.
                    </div>
                `;

            }

        } catch (error) {

            console.error("Reports API error:", error);

            showError(error.message || "Unable to load reports.");

        }

    }


    // Reload data when report period changes.
    rangeSelect.addEventListener("change", loadReports);


    // Initial load.
    loadReports();

});