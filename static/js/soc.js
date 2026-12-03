/* Shared CyberGuard AI Enterprise SOC Frontend Utilities */

function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function badgeForLabel(label) {
    switch (label) {
        case "Normal Traffic":
            return '<span class="soc-pill soc-pill-success"><i class="bi bi-check-circle-fill"></i>Normal Traffic</span>';
        case "SQL Injection":
            return '<span class="soc-pill soc-pill-danger"><i class="bi bi-database-exclamation"></i>SQL Injection</span>';
        case "XSS Attack":
            return '<span class="soc-pill soc-pill-warning"><i class="bi bi-code-slash"></i>XSS Attack</span>';
        case "Brute Force Attack":
            return '<span class="soc-pill soc-pill-danger"><i class="bi bi-key-fill"></i>Brute Force</span>';
        case "API Abuse":
            return '<span class="soc-pill soc-pill-royal"><i class="bi bi-speedometer"></i>API Abuse</span>';
        case "Suspicious Activity":
            return '<span class="soc-pill soc-pill-purple"><i class="bi bi-exclamation-diamond"></i>Suspicious</span>';
        default:
            return `<span class="soc-pill soc-pill-slate">${escapeHtml(label)}</span>`;
    }
}

function badgeForSeverity(sev) {
    switch (sev) {
        case "Critical":
            return '<span class="soc-pill soc-pill-danger">Critical</span>';
        case "High":
            return '<span class="soc-pill soc-pill-warning">High</span>';
        case "Medium":
            return '<span class="soc-pill soc-pill-royal">Medium</span>';
        case "Low":
            return '<span class="soc-pill soc-pill-slate">Low</span>';
        default:
            return `<span class="soc-pill soc-pill-slate">${escapeHtml(sev)}</span>`;
    }
}

function badgeForAction(action) {
    if (action === "Allowed") {
        return '<span class="soc-pill soc-pill-success">Allowed</span>';
    }
    if (action === "Blocked" || action === "IP-Blocked") {
        return `<span class="soc-pill soc-pill-danger">${escapeHtml(action)}</span>`;
    }
    if (action === "Rate-Limited" || action === "Rejected") {
        return `<span class="soc-pill soc-pill-warning">${escapeHtml(action)}</span>`;
    }
    return `<span class="soc-pill soc-pill-slate">${escapeHtml(action)}</span>`;
}

function formatDuration(seconds) {
    const s = Math.max(0, Number(seconds || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (h > 0) return `${h}h ${m}m ${rem}s`;
    if (m > 0) return `${m}m ${rem}s`;
    return `${rem}s`;
}

function showToast(message, variant = "primary") {
    const container = document.getElementById("soc-toast-container");
    if (!container) return;

    const bgMap = {
        primary: "text-bg-primary",
        success: "text-bg-success",
        danger: "text-bg-danger",
        warning: "text-bg-warning",
    };
    const cls = bgMap[variant] || "text-bg-primary";

    const el = document.createElement("div");
    el.className = `toast align-items-center ${cls} border-0 shadow-sm`;
    el.setAttribute("role", "alert");
    el.innerHTML = `
        <div class="d-flex">
            <div class="toast-body fw-medium">${escapeHtml(message)}</div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    container.appendChild(el);
    const toast = new bootstrap.Toast(el, { delay: 3800 });
    toast.show();
    el.addEventListener("hidden.bs.toast", () => el.remove());
}

async function fetchJson(url, options = {}) {
    const resp = await fetch(url, {
        headers: { "Content-Type": "application/json", ...(options.headers || {}) },
        ...options,
    });
    const data = await resp.json();
    if (!resp.ok) {
        throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
}

async function refreshGlobalAlertBadge() {
    const badges = [
        document.getElementById("sidebar-alert-badge"),
        document.getElementById("mobile-alert-badge"),
    ];
    try {
        const data = await fetchJson("/api/dashboard/stats");
        const count = data.open_alerts || 0;
        badges.forEach((badgeEl) => {
            if (!badgeEl) return;
            badgeEl.textContent = count;
            badgeEl.style.display = count > 0 ? "inline-block" : "none";
        });
    } catch (_) {
        // Ignore transient polling error
    }
}

document.addEventListener("DOMContentLoaded", () => {
    refreshGlobalAlertBadge();
    setInterval(refreshGlobalAlertBadge, 8000);
});
