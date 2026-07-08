document.addEventListener("DOMContentLoaded", () => {
    // DOM Elements
    const navItems = document.querySelectorAll(".nav-item");
    const tabContents = document.querySelectorAll(".tab-content");
    const btnRefresh = document.getElementById("btn-refresh");
    
    // Filters
    const filterScope = document.getElementById("filter-scope");
    const filterStatus = document.getElementById("filter-status");

    // Recall form
    const formRecall = document.getElementById("form-recall");
    const recallType = document.getElementById("recall-type");
    const recallTarget = document.getElementById("recall-target");
    const recallStatusMsg = document.getElementById("recall-status-msg");

    let allIocsData = [];

    // Tab Switching
    navItems.forEach(item => {
        item.addEventListener("click", () => {
            const targetTab = item.getAttribute("data-tab");
            
            navItems.forEach(i => i.classList.remove("active"));
            item.classList.add("active");

            tabContents.forEach(content => {
                content.classList.remove("active");
                if (content.getAttribute("id") === `tab-${targetTab}`) {
                    content.classList.add("active");
                }
            });
        });
    });

    // API fetch wrapper
    async function fetchData(url, options = {}) {
        try {
            const res = await fetch(url, options);
            if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
            return await res.json();
        } catch (e) {
            console.error(`Fetch error on ${url}:`, e);
            return null;
        }
    }

    // Load Dashboard Statistics
    async function loadDashboardMetrics() {
        const data = await fetchData("/api/dashboard");
        if (!data) return;

        document.getElementById("metric-reports").textContent = data.reports_count || 0;
        document.getElementById("metric-approved").textContent = data.approved_count || 0;
        document.getElementById("metric-quarantined").textContent = data.quarantined_count || 0;
        document.getElementById("metric-rejected").textContent = data.rejected_count || 0;
    }

    // Load recent IOCs (Overview table)
    async function loadRecentIocs() {
        const data = await fetchData("/api/iocs");
        if (!data) return;
        
        allIocsData = data; // Cache globally
        
        const tbody = document.querySelector("#table-recent-iocs tbody");
        tbody.innerHTML = "";

        if (data.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center">수집된 지표가 없습니다.</td></tr>`;
            return;
        }

        // Show top 5 recent IOCs
        const recent = data.slice(0, 5);
        recent.forEach(ioc => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td style="font-family: var(--font-mono);">${ioc.ioc_id}</td>
                <td><span class="badge priority-2">${ioc.ioc_scope.toUpperCase()}</span></td>
                <td>${ioc.ioc_value}</td>
                <td style="font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);">${ioc.raw_form}</td>
                <td>${ioc.context}</td>
                <td class="text-center" style="font-weight: 600;">${ioc.vetting_score.toFixed(1)}</td>
                <td><span class="badge-status ${ioc.status}">${ioc.status}</span></td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Load & Render all IOCs under Register tab
    function renderAllIocs() {
        const scope = filterScope.value;
        const status = filterStatus.value;
        
        const tbody = document.querySelector("#table-all-iocs tbody");
        tbody.innerHTML = "";

        // Filter cached data
        const filtered = allIocsData.filter(ioc => {
            const scopeMatch = scope === "all" || ioc.ioc_scope === scope;
            const statusMatch = status === "all" || ioc.status === status;
            return scopeMatch && statusMatch;
        });

        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" class="text-center">조건에 만족하는 지표 대장이 없습니다.</td></tr>`;
            return;
        }

        filtered.forEach(ioc => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td style="font-family: var(--font-mono);">${ioc.ioc_id}</td>
                <td><span class="badge priority-2">${ioc.ioc_scope.toUpperCase()}</span></td>
                <td><strong>${ioc.ioc_value}</strong></td>
                <td style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">${ioc.raw_form}</td>
                <td>${ioc.context}</td>
                <td class="text-center">${ioc.vetting_score.toFixed(1)}</td>
                <td style="color: var(--text-muted);">${ioc.expiry_at || '영구 (No Expiry)'}</td>
                <td><span class="badge-status ${ioc.status}">${ioc.status}</span></td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Load Threat Reports list
    async function loadReports() {
        const data = await fetchData("/api/reports");
        if (!data) return;

        const tbody = document.querySelector("#table-reports-list tbody");
        tbody.innerHTML = "";

        if (data.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" class="text-center">수집된 보고서가 없습니다.</td></tr>`;
            return;
        }

        data.forEach(rep => {
            const tr = document.createElement("tr");
            
            // Severity color
            let sevClass = "text-muted";
            if (rep.severity === "Critical") sevClass = "text-danger";
            else if (rep.severity === "High") sevClass = "text-warning";
            else if (rep.severity === "Medium") sevClass = "text-success";
            
            tr.innerHTML = `
                <td style="font-family: var(--font-mono);">${rep.source_id}</td>
                <td style="white-space: normal; font-weight: 500;">${rep.report_title}</td>
                <td>${rep.publisher}</td>
                <td>${rep.threat_type}</td>
                <td>${rep.campaign_actor || '<span style="color: var(--text-muted);">미확인</span>'}</td>
                <td class="${sevClass}" style="font-weight: 600;">${rep.severity}</td>
                <td class="text-center" style="font-weight: 600; color: var(--accent-blue);">${rep.relevance_score.toFixed(1)}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Refresh Action
    async function refreshAll() {
        await loadDashboardMetrics();
        await loadRecentIocs();
        renderAllIocs();
        await loadReports();
    }

    btnRefresh.addEventListener("click", refreshAll);
    filterScope.addEventListener("change", renderAllIocs);
    filterStatus.addEventListener("change", renderAllIocs);

    // Emergency Recall Submit Action
    formRecall.addEventListener("submit", async (e) => {
        e.preventDefault();
        
        const type = recallType.value;
        const target = recallTarget.value.trim();
        
        recallStatusMsg.classList.add("hide");
        
        const payload = { type, target };
        
        const data = await fetchData("/api/iocs/recall", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });

        if (data && data.status === "success") {
            recallStatusMsg.className = "alert-box success";
            recallStatusMsg.innerHTML = `<strong>성공!</strong> ${data.message}`;
            recallStatusMsg.classList.remove("hide");
            recallTarget.value = "";
            refreshAll(); // Reload metrics & register list
        } else {
            recallStatusMsg.className = "alert-box danger";
            recallStatusMsg.innerHTML = `<strong>실패:</strong> 회수 처리 중 오류가 발생했거나 대상을 찾을 수 없습니다.`;
            recallStatusMsg.classList.remove("hide");
        }
    });

    // Initial Load
    refreshAll();
});
