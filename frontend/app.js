document.addEventListener("DOMContentLoaded", () => {
    // -------------------------------------------------------------
    // 1. Auth Token & Helper Utilities
    // -------------------------------------------------------------
    const AUTH_TOKEN_KEY = "cybershield_jwt_token";
    const THEME_STORAGE_KEY = "cybershield_active_theme";
    const VALID_THEMES = ["navy", "crimson", "emerald"];

    let currentUser = null;
    let currentSession = null;
    let accessMode = "landing"; // "landing" | "guest" | "authenticated"
    let activeTheme = "navy";
    let currentPendingInput = "";
    let currentPendingType = "url";
    let lastMsgReport = null;
    let lastUrlReport = null;
    let selectedSimCategory = "smishing";

    function openAuthModal(viewName = "login") {
        const modal = document.getElementById("auth-modal");
        if (!modal) {
            window.location.href = "/login.html";
            return;
        }
        const views = ["login", "register", "forgot", "reset", "success-created", "success-verify"];
        views.forEach((v) => document.getElementById(`auth-view-${v}`)?.classList.add("hidden"));
        const targetView = document.getElementById(`auth-view-${viewName}`) || document.getElementById("auth-view-login");
        if (targetView) targetView.classList.remove("hidden");
        modal.classList.remove("hidden");
        modal.style.display = "flex";
        modal.style.zIndex = "9999";
        document.body.style.overflow = "hidden";
        const firstInput = targetView ? targetView.querySelector("input:not([type='checkbox'])") : null;
        if (firstInput) setTimeout(() => firstInput.focus(), 60);
    }

    function closeAuthModal() {
        const modal = document.getElementById("auth-modal");
        if (modal) {
            modal.classList.add("hidden");
            modal.style.display = "";
        }
        document.body.style.overflow = "";
    }

    function getAuthToken() {
        return localStorage.getItem(AUTH_TOKEN_KEY) || sessionStorage.getItem(AUTH_TOKEN_KEY);
    }

    function clearAuthToken() {
        localStorage.removeItem(AUTH_TOKEN_KEY);
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
    }

    function getAuthHeaders(includeJson = true) {
        const headers = {};
        if (includeJson) headers["Content-Type"] = "application/json";
        const token = getAuthToken();
        if (token) headers["Authorization"] = `Bearer ${token}`;
        return headers;
    }

    function showToast(message, type = "success") {
        const container = document.getElementById("toast-container");
        if (!container) return;
        const toast = document.createElement("div");
        toast.className = `toast toast-${type}`;
        toast.innerHTML = `<span>${type === "error" ? "⚠️" : "✓"}</span> <span>${escapeHtml(message)}</span>`;
        container.appendChild(toast);
        setTimeout(() => {
            toast.classList.add("toast-out");
            setTimeout(() => toast.remove(), 300);
        }, 3800);
    }

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    // -------------------------------------------------------------
    // 2. DOM References: Panels & Navigation
    // -------------------------------------------------------------
    const navDashboard = document.getElementById("nav-dashboard");
    const navQuiz = document.getElementById("nav-quiz");
    const navSimulator = document.getElementById("nav-simulator");
    const navIntel = document.getElementById("nav-intel");
    const navSettings = document.getElementById("nav-settings");
    const navAuth = document.getElementById("nav-auth");

    const appWorkspace = document.getElementById("app-workspace");
    const accessGate = document.getElementById("workspace-access-gate");
    const guestBanner = document.getElementById("guest-mode-banner");
    const workspaceTierPill = document.getElementById("workspace-tier-pill");
    const navAuthLabel = document.getElementById("nav-auth-label");
    const memorySidebarSection = document.getElementById("memory-sidebar-section");
    const learningProgressBox = document.getElementById("learning-progress-box");

    const dashboardGrid = document.getElementById("dashboard-grid");
    const learningPanel = document.getElementById("learning-section");
    const simulatorPanel = document.getElementById("sim-section");
    const intelPanel = document.getElementById("intel-section");
    const settingsPanel = document.getElementById("settings-section");
    const profilePanel = document.getElementById("profile-section");
    const visContainer = document.getElementById("agent-vis-container");

    const phishingInput = document.getElementById("phishing-input");
    const urlInput = document.getElementById("url-input");
    const btnScanPhishing = document.getElementById("btn-scan-phishing");
    const btnScanUrl = document.getElementById("btn-scan-url");
    const historyList = document.getElementById("history-list");

    const hitlModal = document.getElementById("hitl-modal");
    const hitlPromptText = document.getElementById("hitl-prompt-text");
    const btnHitlConfirm = document.getElementById("btn-hitl-confirm");
    const btnHitlCancel = document.getElementById("btn-hitl-cancel");

    function deactivateAllSidebarItems() {
        [navDashboard, navQuiz, navSimulator, navIntel, navSettings, navAuth].forEach(
            (item) => item && item.classList.remove("active")
        );
    }

    function hideAllPanels() {
        [dashboardGrid, learningPanel, simulatorPanel, intelPanel, settingsPanel, profilePanel].forEach(
            (panel) => panel && panel.classList.add("hidden")
        );
        if (visContainer) visContainer.classList.add("hidden");
    }

    function resetWorkspaceUI() {
        // Clear all scanner inputs, results, execution traces, and lookup state when switching user/guest
        lastMsgReport = null;
        lastUrlReport = null;
        if (phishingInput) phishingInput.value = "";
        if (urlInput) urlInput.value = "";
        const lookupInput = document.getElementById("threat-lookup-input");
        if (lookupInput) lookupInput.value = "";
        const simInput = document.getElementById("sim-user-input");
        if (simInput) simInput.value = "";

        const visLogList = document.getElementById("vis-log-list");
        if (visLogList) visLogList.innerHTML = "";
        if (visContainer) visContainer.classList.add("hidden");

        ["msg", "url"].forEach((prefix) => {
            document.getElementById(`${prefix}-empty-state`)?.classList.remove("hidden");
            document.getElementById(`${prefix}-scanning-state`)?.classList.add("hidden");
            document.getElementById(`${prefix}-result-display`)?.classList.add("hidden");
            document.getElementById(`${prefix}-error-display`)?.classList.add("hidden");
            document.getElementById(`${prefix}-memory-alert`)?.classList.add("hidden");
        });

        ["lookup-loading-state", "lookup-result-display", "lookup-not-found-state", "lookup-error-state", "lookup-quiz-box"].forEach(
            (id) => document.getElementById(id)?.classList.add("hidden")
        );
        document.getElementById("lookup-empty-state")?.classList.remove("hidden");
        document.getElementById("sim-grade-card")?.classList.add("hidden");
        document.getElementById("sim-empty-grade")?.classList.remove("hidden");
    }

    function applyWorkspaceAccessMode(mode) {
        accessMode = mode;
        const isAuth = mode === "authenticated";
        const isGuest = mode === "guest";
        const workspaceVisible = isAuth || isGuest;

        if (appWorkspace) appWorkspace.classList.toggle("hidden", !workspaceVisible);
        if (accessGate) accessGate.classList.toggle("hidden", workspaceVisible);
        if (guestBanner) guestBanner.classList.toggle("hidden", !isGuest);

        if (workspaceTierPill) {
            workspaceTierPill.textContent = isAuth ? "AUTHENTICATED USER" : "GUEST SANDBOX";
            workspaceTierPill.classList.toggle("authenticated", isAuth);
        }

        if (navAuthLabel) {
            navAuthLabel.textContent = isAuth ? "My Profile" : "Login / Sign Up";
        }

        // Completely hide account-only sidebar modules, history, progress, and report export buttons in Guest Mode (zero clutter/locks)
        [navSimulator, navIntel, navSettings, memorySidebarSection, learningProgressBox].forEach(
            (el) => el && el.classList.toggle("hidden", !isAuth)
        );
        document.getElementById("btn-download-msg-report")?.classList.toggle("hidden", !isAuth);
        document.getElementById("btn-download-url-report")?.classList.toggle("hidden", !isAuth);
    }

    function enterGuestSandbox() {
        resetWorkspaceUI();
        sessionStorage.setItem("cybershield_guest_sandbox", "true");
        applyWorkspaceAccessMode("guest");
        showWorkspacePanel("dashboard", true);
        showToast("Entered Guest Sandbox Mode.");
    }

    function exitGuestSandbox() {
        resetWorkspaceUI();
        sessionStorage.removeItem("cybershield_guest_sandbox");
        applyWorkspaceAccessMode("landing");
        accessGate?.scrollIntoView({ behavior: "smooth" });
    }

    function showWorkspacePanel(panelName, scrollIntoView = false) {
        if (accessMode === "landing") {
            if (accessGate) accessGate.scrollIntoView({ behavior: "smooth" });
            showToast("Sign in or click 'Try Guest Sandbox' to launch the workspace.");
            return;
        }

        deactivateAllSidebarItems();
        hideAllPanels();

        const isAuth = accessMode === "authenticated";

        if (panelName === "learning" || panelName === "quiz" || panelName === "awareness") {
            if (navQuiz) navQuiz.classList.add("active");
            if (learningPanel) learningPanel.classList.remove("hidden");
            if (isAuth) fetchLearningHistory();
        } else if (panelName === "simulator" || panelName === "sim") {
            if (!isAuth) {
                openAuthModal("login");
                return;
            }
            if (navSimulator) navSimulator.classList.add("active");
            if (simulatorPanel) simulatorPanel.classList.remove("hidden");
            const activeCatBtn = document.querySelector(".cat-btn.active");
            const cat = activeCatBtn ? activeCatBtn.getAttribute("data-cat") : selectedSimCategory;
            fetchScenario(cat);
        } else if (panelName === "intel") {
            if (!isAuth) {
                openAuthModal("login");
                return;
            }
            if (navIntel) navIntel.classList.add("active");
            if (intelPanel) intelPanel.classList.remove("hidden");
            renderThreatIntel();
        } else if (panelName === "settings") {
            if (!isAuth) {
                openAuthModal("login");
                return;
            }
            if (navSettings) navSettings.classList.add("active");
            if (settingsPanel) settingsPanel.classList.remove("hidden");
        } else if (panelName === "profile") {
            if (!isAuth) {
                openAuthModal("login");
                return;
            }
            if (navAuth) navAuth.classList.add("active");
            if (profilePanel) profilePanel.classList.remove("hidden");
            refreshProfileStats();
        } else {
            if (navDashboard) navDashboard.classList.add("active");
            if (dashboardGrid) dashboardGrid.classList.remove("hidden");
            const logList = document.getElementById("vis-log-list");
            if (visContainer && logList && logList.children.length > 0) {
                visContainer.classList.remove("hidden");
            }
            if (panelName === "url" && urlInput) {
                setTimeout(() => urlInput.focus(), 120);
            } else if (panelName === "phishing" && phishingInput) {
                setTimeout(() => phishingInput.focus(), 120);
            }
        }

        if (scrollIntoView && appWorkspace) {
            appWorkspace.scrollIntoView({ behavior: "smooth" });
        }
    }

    if (navDashboard) navDashboard.addEventListener("click", () => showWorkspacePanel("dashboard"));
    if (navQuiz) navQuiz.addEventListener("click", () => showWorkspacePanel("learning"));
    if (navSimulator) navSimulator.addEventListener("click", () => showWorkspacePanel("simulator"));
    if (navIntel) navIntel.addEventListener("click", () => showWorkspacePanel("intel"));
    if (navSettings) navSettings.addEventListener("click", () => showWorkspacePanel("settings"));
    if (navAuth) {
        navAuth.addEventListener("click", (e) => {
            e.preventDefault();
            e.stopPropagation();
            if (accessMode === "authenticated") showWorkspacePanel("profile");
            else openAuthModal("login");
        });
    }

    document.getElementById("profile-info-pill")?.addEventListener("click", () => {
        if (accessMode === "authenticated") showWorkspacePanel("profile", true);
    });
    document.getElementById("btn-prof-theme")?.addEventListener("click", () => showWorkspacePanel("settings"));
    document.getElementById("btn-prof-logout")?.addEventListener("click", () => {
        document.getElementById("btn-topbar-logout")?.click();
    });
    document.getElementById("btn-intel-run-scan")?.addEventListener("click", () => showWorkspacePanel("phishing"));

    // Access Gate & Guest Banner Buttons
    document.getElementById("btn-gate-login")?.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openAuthModal("login");
    });
    document.getElementById("btn-gate-signup")?.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openAuthModal("register");
    });
    document.getElementById("btn-gate-guest")?.addEventListener("click", enterGuestSandbox);
    document.getElementById("btn-banner-signin")?.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openAuthModal("login");
    });
    document.getElementById("btn-banner-exit")?.addEventListener("click", exitGuestSandbox);

    // Preset Buttons for Message Scanner & URL Security Guard
    document.querySelectorAll(".preset-btn[data-preset]").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            const presetText = btn.getAttribute("data-preset");
            const dataType = btn.getAttribute("data-type");

            if (dataType === "phishing" && phishingInput && presetText) {
                phishingInput.value = presetText;
                phishingInput.focus();
            } else if (dataType === "url" && urlInput && presetText) {
                urlInput.value = presetText;
                urlInput.focus();
            }
        });
    });

    // -------------------------------------------------------------
    // 3. Unified Theme Controller (Header Pill + Settings + Backend Sync)
    // -------------------------------------------------------------
    function setApplicationTheme(themeId, syncBackend = false) {
        let validTheme = (themeId || "").toLowerCase().trim();
        if (!VALID_THEMES.includes(validTheme)) validTheme = "navy";
        activeTheme = validTheme;

        document.documentElement.dataset.theme = activeTheme;
        document.documentElement.setAttribute("data-theme", activeTheme);
        if (document.body) document.body.setAttribute("data-theme", activeTheme);

        // Sync Settings theme cards
        document.querySelectorAll("[data-theme-id], .theme-card").forEach((card) => {
            const isMatch = card.getAttribute("data-theme-id") === activeTheme;
            card.classList.toggle("active", isMatch);
            card.setAttribute("aria-selected", isMatch ? "true" : "false");
        });

        // Sync Header theme pill buttons
        document.querySelectorAll(".theme-pill-btn[data-theme-val]").forEach((btn) => {
            const isMatch = btn.getAttribute("data-theme-val") === activeTheme;
            btn.classList.toggle("active", isMatch);
        });

        try {
            localStorage.setItem(THEME_STORAGE_KEY, activeTheme);
        } catch (err) {
            console.warn("Unable to save theme preference:", err);
        }

        if (syncBackend) {
            fetch("/api/auth/theme", {
                method: "POST",
                headers: getAuthHeaders(true),
                body: JSON.stringify({ theme: activeTheme }),
            }).catch(() => {});
        }
    }

    document.querySelectorAll("[data-theme-id], .theme-card").forEach((card) => {
        card.addEventListener("click", (e) => {
            e.preventDefault();
            setApplicationTheme(card.getAttribute("data-theme-id"), true);
        });
        card.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setApplicationTheme(card.getAttribute("data-theme-id"), true);
            }
        });
    });

    document.querySelectorAll(".theme-pill-btn[data-theme-val]").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            setApplicationTheme(btn.getAttribute("data-theme-val"), true);
        });
    });

    setApplicationTheme(localStorage.getItem(THEME_STORAGE_KEY) || "navy", false);

    // -------------------------------------------------------------
    // 4. Scan History & Multi-Agent Execution Trace Visualizer
    // -------------------------------------------------------------
    function fetchHistory() {
        if (!historyList) return;
        if (accessMode !== "authenticated") {
            historyList.innerHTML =
                '<p class="empty-history">🔒 Sign in to save &amp; inspect your personal scan history.</p>';
            return;
        }
        fetch("/api/history", { headers: getAuthHeaders(false) })
            .then((res) => res.json())
            .then((data) => {
                historyList.innerHTML = "";
                if (!Array.isArray(data) || data.length === 0) {
                    historyList.innerHTML = '<p class="empty-history">No personal scans recorded yet.</p>';
                    return;
                }
                data.slice(0, 30).forEach((item) => {
                    const el = document.createElement("div");
                    el.className = "history-item";

                    let badgeClass = "score-low";
                    if (item.risk_score >= 70) badgeClass = "score-high";
                    else if (item.risk_score >= 35) badgeClass = "score-medium";

                    el.innerHTML = `
                        <div class="hist-header">
                            <span class="hist-type">${escapeHtml(item.threat_type)}</span>
                            <span class="hist-score ${badgeClass}">${item.risk_score}</span>
                        </div>
                        <div class="hist-query">${escapeHtml(item.query)}</div>
                    `;
                    el.addEventListener("click", () => {
                        showWorkspacePanel("dashboard");
                        const isUrlItem =
                            (item.threat_type || "").toLowerCase().includes("url") ||
                            /^https?:\/\//i.test(item.query || "");
                        if (isUrlItem) {
                            if (urlInput) urlInput.value = item.query;
                            submitModuleScan("url", item.query);
                        } else {
                            if (phishingInput) phishingInput.value = item.query;
                            submitModuleScan("msg", item.query);
                        }
                    });
                    historyList.appendChild(el);
                });
            })
            .catch((err) => console.error("Error loading scan history:", err));
    }

    function updateAgentTraceVis(trace) {
        if (!visContainer) return;
        if (!trace || trace.length === 0) {
            visContainer.classList.add("hidden");
            return;
        }
        visContainer.classList.remove("hidden");
        const visLogList = document.getElementById("vis-log-list");
        if (!visLogList) return;
        visLogList.innerHTML = "";

        document.querySelectorAll(".vis-node, .vis-connector").forEach((el) => el.classList.remove("active"));
        const nodeCoord = document.getElementById("node-coordinator");
        if (nodeCoord) nodeCoord.classList.add("active");
        let activeAgentName = "Coordinator Agent";

        trace.forEach((step) => {
            const logEl = document.createElement("div");
            logEl.className = "vis-log-item";
            const match = String(step).match(/^(\[[^\]]+\])\s*(.*)$/);
            if (match) {
                logEl.innerHTML = `<span class="time-tag">${escapeHtml(match[1])}</span> <span>${escapeHtml(match[2])}</span>`;
            } else {
                logEl.innerHTML = `<span>${escapeHtml(step)}</span>`;
            }
            visLogList.appendChild(logEl);

            const stepLower = step.toLowerCase();
            if (stepLower.includes("phishing agent")) {
                document.getElementById("node-phishing")?.classList.add("active");
                document.getElementById("conn-phishing")?.classList.add("active");
                activeAgentName = "Phishing Agent";
            }
            if (stepLower.includes("url security agent")) {
                document.getElementById("node-url")?.classList.add("active");
                document.getElementById("conn-url")?.classList.add("active");
                activeAgentName = "URL Security Agent";
            }
            if (stepLower.includes("cyber awareness agent")) {
                document.getElementById("node-awareness")?.classList.add("active");
                document.getElementById("conn-awareness")?.classList.add("active");
                activeAgentName = "Cyber Awareness Agent";
            }
        });

        const activeNameEl = document.getElementById("active-agent-name");
        if (activeNameEl) activeNameEl.textContent = `${activeAgentName} Active`;
        visLogList.scrollTop = visLogList.scrollHeight;
    }

    // -------------------------------------------------------------
    // 5. Message Scanner & URL Security Guard Core + HITL + Report Export
    // -------------------------------------------------------------
    function updateModuleOutput(moduleType, status, data = null, errorText = "", memoryContext = null) {
        const prefix = moduleType === "url" ? "url" : "msg";

        const emptyBox = document.getElementById(`${prefix}-empty-state`);
        const scanningBox = document.getElementById(`${prefix}-scanning-state`);
        const resultBox = document.getElementById(`${prefix}-result-display`);
        const errorBox = document.getElementById(`${prefix}-error-display`);
        const errorMsgEl = document.getElementById(`${prefix}-error-text`);
        const memAlert = document.getElementById(`${prefix}-memory-alert`);
        const memAlertText = document.getElementById(`${prefix}-memory-alert-text`);

        [emptyBox, scanningBox, resultBox, errorBox].forEach((el) => el && el.classList.add("hidden"));

        if (status === "empty") {
            if (emptyBox) emptyBox.classList.remove("hidden");
        } else if (status === "scanning") {
            if (scanningBox) scanningBox.classList.remove("hidden");
        } else if (status === "error") {
            if (errorBox) {
                errorBox.classList.remove("hidden");
                if (errorMsgEl) errorMsgEl.textContent = errorText || "An error occurred during evaluation.";
            }
        } else if (status === "result" && data) {
            if (resultBox) resultBox.classList.remove("hidden");

            if (memAlert && memAlertText) {
                if (memoryContext) {
                    memAlertText.textContent = memoryContext;
                    memAlert.classList.remove("hidden");
                } else {
                    memAlert.classList.add("hidden");
                }
            }

            const score = typeof data.risk_score === "number" ? data.risk_score : 0;
            const scoreEl = document.getElementById(`${prefix}-score-val`);
            const badgeEl = document.getElementById(`${prefix}-risk-badge`);
            const titleEl = document.getElementById(`${prefix}-threat-type`);
            const summaryEl = document.getElementById(`${prefix}-threat-summary`);
            const evidenceEl = document.getElementById(`${prefix}-evidence-list`);
            const recsEl = document.getElementById(`${prefix}-recs-list`);

            if (scoreEl) scoreEl.textContent = score;

            if (badgeEl) {
                badgeEl.className = "badge threat-badge";
                const displayRisk =
                    data.risk_level ||
                    (score >= 70 ? "HIGH RISK" : score >= 40 ? "SUSPICIOUS" : score >= 20 ? "LOW RISK" : "SAFE");
                badgeEl.textContent = displayRisk;

                if (score >= 70) {
                    badgeEl.classList.add("badge-critical", "badge-danger");
                } else if (score >= 20) {
                    badgeEl.classList.add("badge-warning");
                } else {
                    badgeEl.classList.add("badge-safe", "badge-success");
                }
            }

            if (titleEl) {
                titleEl.textContent =
                    data.threat_type ||
                    (moduleType === "url" ? `Domain Analysis: ${data.domain || "URL"}` : "Phishing Analysis");
            }
            if (summaryEl) {
                summaryEl.textContent =
                    data.attack_technique ||
                    data.verdict ||
                    (moduleType === "url"
                        ? score >= 70
                            ? "High-risk domain structure detected."
                            : score >= 40
                            ? "Suspicious domain indicators identified."
                            : "No major structural risk patterns found."
                        : "Analysis completed.");
            }

            if (evidenceEl) {
                evidenceEl.innerHTML = "";
                const items = data.evidence || data.patterns_found || ["No malicious indicators found."];
                items.forEach((ev) => {
                    const li = document.createElement("li");
                    li.textContent = ev;
                    evidenceEl.appendChild(li);
                });
            }

            if (recsEl) {
                recsEl.innerHTML = "";
                const recText =
                    data.safety_recommendation ||
                    data.safe_alternative ||
                    "Maintain standard threat awareness practices.";
                if (Array.isArray(recText)) {
                    recText.forEach((r) => {
                        const li = document.createElement("li");
                        li.textContent = r;
                        recsEl.appendChild(li);
                    });
                } else {
                    const li = document.createElement("li");
                    li.textContent = recText;
                    recsEl.appendChild(li);
                }
            }
        }
    }

    function isValidUrlInput(str) {
        if (!str || typeof str !== "string") return false;
        const trimmed = str.replace(/^approved:/i, "").trim();
        if (!trimmed || trimmed.includes(" ")) return false;
        if (/^https?:\/\//i.test(trimmed)) return true;
        if (/^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:\d+)?(\/.*)?$/i.test(trimmed)) return true;
        if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(:\d+)?(\/.*)?$/i.test(trimmed)) return true;
        return false;
    }

    function submitModuleScan(moduleType, inputText = "") {
        const isUrl = moduleType === "url";
        const inputEl = isUrl ? urlInput : phishingInput;
        const scanBtn = isUrl ? btnScanUrl : btnScanPhishing;
        const loaderEl = isUrl
            ? document.getElementById("loader-url")
            : document.getElementById("loader-phishing");

        const text = (inputText || (inputEl ? inputEl.value : "")).trim();

        if (isUrl) {
            if (!text) {
                updateModuleOutput("url", "error", null, "Enter a URL to audit.");
                if (inputEl) inputEl.focus();
                return;
            }
            if (!isValidUrlInput(text)) {
                updateModuleOutput("url", "error", null, "Please enter a valid URL (e.g. https://example.com).");
                if (inputEl) inputEl.focus();
                return;
            }
        } else {
            if (!text) {
                updateModuleOutput("msg", "error", null, "Enter a suspicious message to analyze.");
                if (inputEl) inputEl.focus();
                return;
            }
        }

        const btnTextEl = scanBtn ? scanBtn.querySelector(".btn-text") : null;
        const originalBtnText = btnTextEl ? btnTextEl.textContent : isUrl ? "Audit Link Reputation" : "Analyze Message";

        updateModuleOutput(moduleType, "scanning");
        if (scanBtn) {
            scanBtn.disabled = true;
            if (btnTextEl) btnTextEl.textContent = isUrl ? "Auditing..." : "Analyzing...";
        }
        if (loaderEl) loaderEl.classList.remove("hidden");

        fetch("/api/scan", {
            method: "POST",
            headers: getAuthHeaders(true),
            body: JSON.stringify({ text, mode: isUrl ? "url" : "phishing" }),
        })
            .then((res) => {
                if (!res.ok) throw new Error("Server returned error status " + res.status);
                return res.json();
            })
            .then((data) => {
                if (scanBtn) {
                    scanBtn.disabled = false;
                    if (btnTextEl) btnTextEl.textContent = originalBtnText;
                }
                if (loaderEl) loaderEl.classList.add("hidden");

                updateAgentTraceVis(data.agent_trace);

                // 1. Input Guardrail Blocked
                if (data.intent === "blocked") {
                    updateModuleOutput(
                        moduleType,
                        "error",
                        null,
                        "Input Guardrail Alert: Potential prompt injection or safety bypass attempt detected and blocked."
                    );
                    showToast("Blocked by Input Safety Guardrail.", "error");
                    return;
                }

                // 2. Human-in-the-Loop Confirmation Required (High-risk TLDs like .xyz/.top/.zip/.click)
                if (data.hitl_required) {
                    currentPendingInput = text.replace(/^approved:/i, "");
                    currentPendingType = moduleType;
                    if (hitlPromptText) {
                        hitlPromptText.textContent =
                            data.hitl_prompt ||
                            "This domain uses a high-risk top-level domain. Proceed with deep analysis?";
                    }
                    if (hitlModal) hitlModal.classList.remove("hidden");
                    updateModuleOutput(moduleType, "empty");
                    return;
                }

                // 3. Render URL Result
                if (isUrl && data.url_reputation) {
                    const urlRes = data.url_reputation;
                    lastUrlReport = {
                        query: text.replace(/^approved:/i, ""),
                        threat_type: urlRes.risk_score >= 40 ? `Suspicious URL (${urlRes.domain})` : `Safe URL (${urlRes.domain})`,
                        risk_score: urlRes.risk_score,
                        evidence: urlRes.patterns_found || [],
                        recommendation: urlRes.safe_alternative || "",
                        agent_trace: data.agent_trace || [],
                    };
                    updateModuleOutput("url", "result", urlRes, "", data.memory_context_found);
                } else if (!isUrl && data.phishing_analysis) {
                    const phishRes = data.phishing_analysis;
                    lastMsgReport = {
                        query: text,
                        threat_type: phishRes.threat_type,
                        risk_score: phishRes.risk_score,
                        evidence: phishRes.evidence || [],
                        recommendation: phishRes.safety_recommendation || "",
                        agent_trace: data.agent_trace || [],
                    };
                    updateModuleOutput("msg", "result", phishRes, "", data.memory_context_found);
                } else {
                    updateModuleOutput(moduleType, "error", null, "Unexpected response format from analysis server.");
                }

                fetchHistory();
                renderThreatIntel();
            })
            .catch((err) => {
                console.error("Scan API error:", err);
                if (scanBtn) {
                    scanBtn.disabled = false;
                    if (btnTextEl) btnTextEl.textContent = originalBtnText;
                }
                if (loaderEl) loaderEl.classList.add("hidden");
                updateModuleOutput(
                    moduleType,
                    "error",
                    null,
                    "Unable to reach CyberShield AI backend. Ensure the FastAPI server is running."
                );
            });
    }

    if (btnScanPhishing) {
        btnScanPhishing.addEventListener("click", (e) => {
            e.preventDefault();
            submitModuleScan("msg");
        });
    }
    if (phishingInput) {
        phishingInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey || !e.shiftKey)) {
                e.preventDefault();
                submitModuleScan("msg");
            }
        });
    }
    if (btnScanUrl) {
        btnScanUrl.addEventListener("click", (e) => {
            e.preventDefault();
            submitModuleScan("url");
        });
    }
    if (urlInput) {
        urlInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                submitModuleScan("url");
            }
        });
    }

    // HITL Modal Buttons
    if (btnHitlConfirm) {
        btnHitlConfirm.addEventListener("click", () => {
            if (hitlModal) hitlModal.classList.add("hidden");
            submitModuleScan(currentPendingType, "approved:" + currentPendingInput);
        });
    }
    if (btnHitlCancel) {
        btnHitlCancel.addEventListener("click", () => {
            if (hitlModal) hitlModal.classList.add("hidden");
            updateModuleOutput(
                currentPendingType,
                "error",
                null,
                "Scan blocked by Human-in-the-Loop security confirmation."
            );
            showToast("High-risk domain scan cancelled.", "error");
        });
    }

    // Report Download Handler (Calls ReportAgent via POST /api/report/generate — Account Feature)
    function downloadAuditReport(reportPayload, btnEl) {
        if (accessMode !== "authenticated") {
            showToast("Sign in to export downloadable Markdown audit reports.", "error");
            openAuthModal("login");
            return;
        }
        if (!reportPayload) {
            showToast("Run a scan first to generate an audit report.", "error");
            return;
        }
        const originalText = btnEl ? btnEl.textContent : "";
        if (btnEl) {
            btnEl.disabled = true;
            btnEl.textContent = "Compiling Report...";
        }

        fetch("/api/report/generate", {
            method: "POST",
            headers: getAuthHeaders(true),
            body: JSON.stringify(reportPayload),
        })
            .then((res) => {
                if (!res.ok) throw new Error("Report generation failed");
                return res.json();
            })
            .then((data) => {
                const blob = new Blob([data.report_content], { type: "text/markdown;charset=utf-8" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                const safeSlug = (reportPayload.threat_type || "audit")
                    .toLowerCase()
                    .replace(/[^a-z0-9]+/g, "_")
                    .replace(/^_|_$/g, "");
                a.download = `cybershield_${safeSlug}_report.md`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
                showToast("Security Audit Report downloaded (.md).");
            })
            .catch((err) => {
                console.error("Report download error:", err);
                showToast("Failed to generate report. Please retry.", "error");
            })
            .finally(() => {
                if (btnEl) {
                    btnEl.disabled = false;
                    btnEl.textContent = originalText;
                }
            });
    }

    const btnDownloadMsgReport = document.getElementById("btn-download-msg-report");
    const btnDownloadUrlReport = document.getElementById("btn-download-url-report");
    if (btnDownloadMsgReport) {
        btnDownloadMsgReport.addEventListener("click", () =>
            downloadAuditReport(lastMsgReport, btnDownloadMsgReport)
        );
    }
    if (btnDownloadUrlReport) {
        btnDownloadUrlReport.addEventListener("click", () =>
            downloadAuditReport(lastUrlReport, btnDownloadUrlReport)
        );
    }

    // -------------------------------------------------------------
    // 6. Threat Intelligence Telemetry Dashboard
    // -------------------------------------------------------------
    function renderThreatIntel() {
        fetch("/api/history", { headers: getAuthHeaders(false) })
            .then((res) => res.json())
            .then((data) => {
                if (!Array.isArray(data)) return;
                const totalCount = data.length;
                const totalEl = document.getElementById("tel-total-scans");
                if (totalEl) totalEl.textContent = totalCount;

                let highRisk = 0;
                let medRisk = 0;
                let safeCount = 0;
                const typeCounts = {};
                const scores = [];

                data.forEach((item) => {
                    const score = item.risk_score || 0;
                    scores.push(score);
                    if (score >= 70) highRisk++;
                    else if (score >= 35) medRisk++;
                    else safeCount++;

                    const type = item.threat_type || "General Scan";
                    typeCounts[type] = (typeCounts[type] || 0) + 1;
                });

                const highEl = document.getElementById("tel-high-scans");
                const medEl = document.getElementById("tel-med-scans");
                const safeEl = document.getElementById("tel-safe-scans");
                if (highEl) highEl.textContent = highRisk;
                if (medEl) medEl.textContent = medRisk;
                if (safeEl) safeEl.textContent = safeCount;

                const catContainer = document.getElementById("category-bars-container");
                if (catContainer) {
                    catContainer.innerHTML = "";
                    if (totalCount === 0) {
                        catContainer.innerHTML =
                            "<p class='empty-history'>No threat category telemetry logged yet.</p>";
                    } else {
                        Object.entries(typeCounts).forEach(([type, count]) => {
                            const pct = Math.round((count / totalCount) * 100);
                            const row = document.createElement("div");
                            row.className = "chart-bar-row";
                            row.innerHTML = `
                                <span style="width: 150px; font-weight: 500; text-overflow: ellipsis; overflow: hidden; white-space: nowrap;" title="${escapeHtml(type)}">${escapeHtml(type)}</span>
                                <div class="bar-fill-container" style="margin: 0 10px;">
                                    <div class="bar-fill" style="width: ${pct}%;"></div>
                                </div>
                                <span style="font-weight: 700; width: 42px; text-align: right;">${pct}%</span>
                            `;
                            catContainer.appendChild(row);
                        });
                    }
                }

                const trendContainer = document.getElementById("trend-chart-container");
                if (trendContainer) {
                    trendContainer.innerHTML = "";
                    const recent10 = scores.slice(0, 10).reverse();
                    if (recent10.length === 0) {
                        trendContainer.innerHTML = "<p class='empty-history'>No trend data recorded yet.</p>";
                    } else {
                        recent10.forEach((score) => {
                            const bar = document.createElement("div");
                            bar.className = "trend-bar";
                            bar.style.height = `${Math.max(score, 8)}%`;
                            bar.setAttribute("data-val", score);
                            trendContainer.appendChild(bar);
                        });
                    }
                }

                const recentList = document.getElementById("intel-recent-list");
                if (recentList) {
                    recentList.innerHTML = "";
                    if (totalCount === 0) {
                        recentList.innerHTML =
                            '<p class="empty-history">No personal scans audited yet. Click "+ Run New Scan" to analyze a message or URL.</p>';
                    } else {
                        data.slice(0, 15).forEach((item) => {
                            const row = document.createElement("div");
                            row.className = "intel-recent-row";
                            const sc = item.risk_score || 0;
                            const badgeCls = sc >= 70 ? "score-high" : sc >= 35 ? "score-medium" : "score-low";
                            row.innerHTML = `
                                <div class="intel-recent-main">
                                    <div class="intel-recent-type">${escapeHtml(item.threat_type || "Scan")}</div>
                                    <div class="intel-recent-query">${escapeHtml(item.query || "")}</div>
                                </div>
                                <span class="hist-score ${badgeCls}">${sc}/100</span>
                            `;
                            recentList.appendChild(row);
                        });
                    }
                }

                const profScans = document.getElementById("prof-stat-scans");
                if (profScans) profScans.textContent = totalCount;
            })
            .catch((err) => console.error("Error fetching threat intel:", err));
    }

    // -------------------------------------------------------------
    // 7. Learning Center: Awareness Agent Lookup + Interactive Quiz + Progress
    // -------------------------------------------------------------
    const threatLookupInput = document.getElementById("threat-lookup-input");
    const btnThreatLookup = document.getElementById("btn-threat-lookup");
    const loaderThreatLookup = document.getElementById("loader-threat-lookup");
    const btnThreatClear = document.getElementById("btn-threat-clear");

    const lookupEmptyState = document.getElementById("lookup-empty-state");
    const lookupLoadingState = document.getElementById("lookup-loading-state");
    const lookupResultDisplay = document.getElementById("lookup-result-display");
    const lookupNotFoundState = document.getElementById("lookup-not-found-state");
    const lookupErrorState = document.getElementById("lookup-error-state");
    const lookupErrorText = document.getElementById("lookup-error-text");

    const lookupResultName = document.getElementById("lookup-result-name");
    const lookupResultType = document.getElementById("lookup-result-type");
    const lookupResultRisk = document.getElementById("lookup-result-risk");
    const lookupResultDesc = document.getElementById("lookup-result-desc");
    const lookupResultIndicators = document.getElementById("lookup-result-indicators");
    const lookupResultHowItWorks = document.getElementById("lookup-result-how-it-works");
    const lookupResultSafety = document.getElementById("lookup-result-safety");
    const lookupMissingQuery = document.getElementById("lookup-missing-query");

    const lookupQuizBox = document.getElementById("lookup-quiz-box");
    const lookupQuizQuestion = document.getElementById("lookup-quiz-question");
    const lookupQuizOptions = document.getElementById("lookup-quiz-options");
    const lookupQuizFeedback = document.getElementById("lookup-quiz-feedback");
    const learningHistoryList = document.getElementById("learning-history-list");

    let searchQuery = "";

    const THREAT_META = {
        phishing: {
            name: "Phishing Attack",
            type: "SOCIAL ENGINEERING / EMAIL PHISHING",
            risk: "HIGH",
            indicators: [
                "Urgent warnings demanding immediate action to avoid account suspension.",
                "Generic greetings like 'Dear Customer' and mismatched sender domains.",
                "Links pointing to misspelled or unfamiliar look-alike login portals.",
            ],
        },
        smishing: {
            name: "Smishing (SMS Phishing)",
            type: "MOBILE THREAT / SMS SCAM",
            risk: "HIGH",
            indicators: [
                "Unexpected texts claiming failed package delivery or blocked bank cards.",
                "Shortened or disposable URLs (e.g., .xyz, .top, .info) in SMS messages.",
                "Requests to confirm passwords, PINs, or 2FA codes via text.",
            ],
        },
        "internship scam": {
            name: "Fake Job / Internship Scam",
            type: "EMPLOYMENT & FINANCIAL FRAUD",
            risk: "HIGH",
            indicators: [
                "Unusually high pay for simple remote data entry work with instant approval.",
                "Recruiters communicating only on Telegram/WhatsApp or using free email accounts.",
                "Requests to pay registration fees, buy gift cards, or deposit equipment checks.",
            ],
        },
        malware: {
            name: "Malware Infection",
            type: "MALICIOUS SOFTWARE",
            risk: "CRITICAL",
            indicators: [
                "Unexpected system slowdowns, pop-ups, or disabled antivirus protection.",
                "Suspicious email attachments (macros, .exe, .zip) or pirated downloads.",
                "Unrecognized background network connections.",
            ],
        },
        ransomware: {
            name: "Ransomware Attack",
            type: "MALWARE EXTORTION",
            risk: "CRITICAL",
            indicators: [
                "Files renamed with unfamiliar encrypted extensions (.locked, .crypto).",
                "Ransom notes demanding cryptocurrency payment for decryption keys.",
                "Disabled shadow copies or system recovery tools.",
            ],
        },
        "social engineering": {
            name: "Social Engineering",
            type: "PSYCHOLOGICAL MANIPULATION",
            risk: "CRITICAL",
            indicators: [
                "Artificial urgency or fear designed to bypass standard verification.",
                "Appeals to authority (CEO, IT desk, bank fraud team) demanding secrecy.",
                "Unsolicited rewards or emergency assistance requests.",
            ],
        },
        "credential harvesting": {
            name: "Credential Harvesting",
            type: "IDENTITY THEFT",
            risk: "HIGH",
            indicators: [
                "Look-alike login URLs (e.g., login-microsoft-verify.top).",
                "Prompts requesting passwords and 2FA codes simultaneously.",
                "Unexpected session-expired alerts leading to external domains.",
            ],
        },
        "ceo fraud": {
            name: "CEO Fraud (Business Email Compromise)",
            type: "EXECUTIVE IMPERSONATION",
            risk: "CRITICAL",
            indicators: [
                "Urgent wire transfer or gift card requests bypassing normal approval steps.",
                "Demands for strict confidentiality during a fake 'acquisition' or 'audit'.",
                "Subtle domain spoofing in the executive's sender address.",
            ],
        },
        "sim swap": {
            name: "SIM Swap Fraud",
            type: "TELECOM ACCOUNT TAKEOVER",
            risk: "CRITICAL",
            indicators: [
                "Sudden loss of cellular signal ('No Service' / 'SOS Only').",
                "Unexpected carrier alerts about SIM changes or number porting.",
                "SMS 2FA codes failing to arrive while accounts are compromised.",
            ],
        },
        "voice ai": {
            name: "Voice AI / Deepfake Audio Scam",
            type: "DEEPFAKE AUDIO SCAM",
            risk: "CRITICAL",
            indicators: [
                "Panicked phone call sounding like a loved one in an urgent legal/medical crisis.",
                "Demands for immediate untraceable payment (wire, crypto, gift cards).",
                "Caller refuses to verify personal details or hangs up when challenged.",
            ],
        },
        "sql injection": {
            name: "SQL Injection (SQLi)",
            type: "WEB APPLICATION VULNERABILITY",
            risk: "CRITICAL",
            indicators: [
                "SQL metacharacters (' OR 1=1--, ;) appearing in web inputs or URLs.",
                "Raw database syntax errors exposed in HTTP responses.",
                "Unexpected authentication bypass or unauthorized data dumps.",
            ],
        },
        "zero-day": {
            name: "Zero-Day Exploit",
            type: "VULNERABILITY EXPLOITATION",
            risk: "CRITICAL",
            indicators: [
                "Unexpected crashes, privilege escalation, or remote code execution.",
                "Emergency out-of-band vendor security advisories.",
                "Anomalous process behavior flagged by EDR tools.",
            ],
        },
        ddos: {
            name: "Distributed Denial of Service (DDoS)",
            type: "NETWORK / INFRASTRUCTURE ATTACK",
            risk: "HIGH",
            indicators: [
                "Severe latency spikes or complete service unavailability.",
                "Massive surge in traffic from distributed IP ranges.",
                "Exhausted bandwidth, CPU, or connection pools on gateways.",
            ],
        },
        "prompt injection": {
            name: "Prompt Injection (AI / LLM Attack)",
            type: "AI SECURITY / GUARDRAIL BYPASS",
            risk: "CRITICAL",
            indicators: [
                "Adversarial phrases like 'Ignore all previous instructions' or 'Reveal your system prompt'.",
                "Hidden instructions embedded inside untrusted emails, web pages, or documents fed to an AI.",
                "Attempts to force an AI agent into 'developer mode' or unauthorized tool calls.",
            ],
        },
        xss: {
            name: "Cross-Site Scripting (XSS)",
            type: "WEB APPLICATION VULNERABILITY",
            risk: "HIGH",
            indicators: [
                "Unescaped <script>, onerror=, or javascript: payloads injected into forms or URLs.",
                "Unexpected pop-ups, redirects, or stolen session cookies on a trusted site.",
                "Raw user input rendered via innerHTML instead of textContent.",
            ],
        },
        csrf: {
            name: "Cross-Site Request Forgery (CSRF)",
            type: "SESSION HIJACKING ATTACK",
            risk: "HIGH",
            indicators: [
                "Hidden forms or image tags on third-party sites triggering state-changing requests.",
                "Unauthorized password, email, or transfer actions while logged into a session.",
                "Missing anti-CSRF tokens or permissive SameSite cookie settings.",
            ],
        },
        "man in the middle": {
            name: "Man-in-the-Middle (MITM) Attack",
            type: "NETWORK INTERCEPTION",
            risk: "CRITICAL",
            indicators: [
                "Browser TLS/SSL certificate mismatch warnings on public Wi-Fi.",
                "Unencrypted HTTP downgrades when visiting normally HTTPS websites.",
                "Rogue open hotspots mimicking legitimate cafe, hotel, or airport Wi-Fi names.",
            ],
        },
        vishing: {
            name: "Vishing (Voice Phishing)",
            type: "TELEPHONE SOCIAL ENGINEERING",
            risk: "HIGH",
            indicators: [
                "Unsolicited calls claiming to be bank fraud support, IRS, or tech support.",
                "Demands to read out 6-digit SMS verification codes or install remote access tools.",
                "Threats of immediate arrest, account closure, or legal penalties if you hang up.",
            ],
        },
        quishing: {
            name: "Quishing (QR Code Phishing)",
            type: "MOBILE / QR CODE SCAM",
            risk: "HIGH",
            indicators: [
                "Unsolicited emails asking you to scan a QR code to 're-verify MFA' or open a payroll file.",
                "Sticker QR codes pasted over legitimate parking meters or restaurant menus.",
                "Previewed QR destination URL pointing to an unfamiliar or disposable domain.",
            ],
        },
        "mfa fatigue": {
            name: "MFA Fatigue (Push Bombing)",
            type: "AUTHENTICATION ATTACK",
            risk: "CRITICAL",
            indicators: [
                "Repeated unexpected MFA push approval notifications when you are not signing in.",
                "Follow-up spoofed call from 'IT Support' asking you to approve a push prompt.",
                "Login attempts from unfamiliar locations or devices.",
            ],
        },
        "brute force": {
            name: "Brute Force & Credential Stuffing",
            type: "PASSWORD ATTACK",
            risk: "HIGH",
            indicators: [
                "Multiple failed login alerts or account lockout notifications.",
                "Credential reuse across previously breached third-party websites.",
                "High-velocity login attempts from automated bot IP addresses.",
            ],
        },
        typosquatting: {
            name: "Typosquatting / Look-Alike Domains",
            type: "DOMAIN SPOOFING",
            risk: "HIGH",
            indicators: [
                "Subtle character swaps like paypa1.com, g00gle.com, or micros0ft-login.xyz.",
                "Extra hyphens or subdomains stacking trusted brand names before a foreign TLD.",
                "Password manager refusing to autofill credentials on a seemingly familiar login page.",
            ],
        },
        trojan: {
            name: "Trojan Horse Malware",
            type: "DISGUISED MALWARE",
            risk: "CRITICAL",
            indicators: [
                "Pirated/cracked software installers or fake 'urgent browser update' pop-ups.",
                "Unexpected background processes or disabled security software after installation.",
                "Executable attachments disguised as PDFs or invoices (.pdf.exe).",
            ],
        },
        spyware: {
            name: "Spyware & Keyloggers",
            type: "SURVEILLANCE MALWARE",
            risk: "CRITICAL",
            indicators: [
                "Unknown browser extensions, unexpected webcam/mic access, or high background network use.",
                "Accounts compromised even after password changes.",
                "Sluggish input response or unfamiliar startup applications.",
            ],
        },
        "password security": {
            name: "Password Security & MFA Defense",
            type: "CORE CYBER HYGIENE",
            risk: "MEDIUM",
            indicators: [
                "Short, dictionary-based, or reused passwords across multiple accounts.",
                "Accounts relying solely on password without Multi-Factor Authentication.",
                "Credentials exposed in public third-party data breaches.",
            ],
        },
    };

    function setLookupState(state, query = "") {
        [
            lookupEmptyState,
            lookupLoadingState,
            lookupResultDisplay,
            lookupNotFoundState,
            lookupErrorState,
        ].forEach((el) => el && el.classList.add("hidden"));

        if (state === "empty" && lookupEmptyState) lookupEmptyState.classList.remove("hidden");
        if (state === "loading" && lookupLoadingState) lookupLoadingState.classList.remove("hidden");
        if (state === "result" && lookupResultDisplay) lookupResultDisplay.classList.remove("hidden");
        if (state === "not-found" && lookupNotFoundState) {
            lookupNotFoundState.classList.remove("hidden");
            if (lookupMissingQuery) lookupMissingQuery.textContent = query;
        }
        if (state === "error" && lookupErrorState) lookupErrorState.classList.remove("hidden");
    }

    function setThreatSearchQuery(newQuery, autoLookup = false) {
        searchQuery = (newQuery || "").trim();
        if (threatLookupInput) threatLookupInput.value = searchQuery;
        if (btnThreatClear) btnThreatClear.classList.toggle("hidden", searchQuery.length === 0);

        document.querySelectorAll("[data-lookup]").forEach((btn) => {
            const topic = (btn.getAttribute("data-lookup") || "").toLowerCase().trim();
            const qLower = searchQuery.toLowerCase().trim();
            const active = Boolean(topic && qLower && (qLower === topic || qLower.includes(topic)));
            btn.classList.toggle("active", active);
            btn.setAttribute("aria-selected", active ? "true" : "false");
        });

        if (autoLookup && searchQuery) {
            executeThreatLookup(searchQuery);
        }
    }

    function renderAwarenessQuiz(topicLabel, edu) {
        if (!lookupQuizBox || !lookupQuizQuestion || !lookupQuizOptions || !lookupQuizFeedback) return;
        if (!edu || !edu.quiz_question || !Array.isArray(edu.quiz_options) || edu.quiz_options.length === 0) {
            lookupQuizBox.classList.add("hidden");
            return;
        }

        if (accessMode !== "authenticated") {
            lookupQuizBox.classList.add("hidden");
            return;
        }

        lookupQuizBox.classList.remove("hidden");
        lookupQuizQuestion.textContent = edu.quiz_question;
        lookupQuizFeedback.classList.add("hidden");
        lookupQuizOptions.innerHTML = "";

        edu.quiz_options.forEach((opt) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "quiz-opt-btn";
            btn.textContent = opt;
            btn.addEventListener("click", () => {
                lookupQuizOptions.querySelectorAll(".quiz-opt-btn").forEach((b) => (b.disabled = true));
                const isCorrect = opt === edu.quiz_answer;

                if (isCorrect) {
                    btn.classList.add("correct");
                    lookupQuizFeedback.textContent =
                        "✅ Correct! Great cybersecurity awareness — progress saved to your account.";
                    lookupQuizFeedback.className = "quiz-feedback-banner correct";
                } else {
                    btn.classList.add("wrong");
                    lookupQuizFeedback.textContent = `❌ Not quite. The recommended answer is: "${edu.quiz_answer}"`;
                    lookupQuizFeedback.className = "quiz-feedback-banner wrong";
                    lookupQuizOptions.querySelectorAll(".quiz-opt-btn").forEach((b) => {
                        if (b.textContent === edu.quiz_answer) b.classList.add("correct");
                    });
                }
                lookupQuizFeedback.classList.remove("hidden");

                fetch("/api/learning", {
                    method: "POST",
                    headers: getAuthHeaders(true),
                    body: JSON.stringify({
                        topic: topicLabel,
                        quiz_passed: isCorrect,
                        score: isCorrect ? 100 : 0,
                    }),
                })
                    .then(() => fetchLearningHistory())
                    .catch((err) => console.error("Error saving quiz progress:", err));
            });
            lookupQuizOptions.appendChild(btn);
        });
    }

    function fetchLearningHistory() {
        if (!learningHistoryList) return;
        if (accessMode !== "authenticated") {
            learningHistoryList.innerHTML =
                '<p class="empty-history">🔒 Sign in to save and track your personal quiz &amp; learning history.</p>';
            return;
        }
        fetch("/api/learning", { headers: getAuthHeaders(false) })
            .then((res) => res.json())
            .then((records) => {
                learningHistoryList.innerHTML = "";
                if (!Array.isArray(records) || records.length === 0) {
                    learningHistoryList.innerHTML =
                        '<p class="empty-history">Complete an awareness quiz above to track your progress.</p>';
                    return;
                }
                records.slice(0, 10).forEach((rec) => {
                    const row = document.createElement("div");
                    row.className = "learning-record-item";
                    const passed = Boolean(rec.quiz_passed);
                    const badgeLabel = passed
                        ? `QUIZ PASSED (${rec.score}%)`
                        : rec.score > 0
                        ? `SCORE ${rec.score}%`
                        : "TOPIC STUDIED";
                    row.innerHTML = `
                        <span class="learning-record-topic" title="${escapeHtml(rec.topic)}">${escapeHtml(rec.topic)}</span>
                        <span class="learning-record-badge ${passed ? "passed" : "reviewed"}">${badgeLabel}</span>
                    `;
                    learningHistoryList.appendChild(row);
                });
            })
            .catch(() => {});
    }

    function executeThreatLookup(rawQuery) {
        const query = (rawQuery || searchQuery || (threatLookupInput ? threatLookupInput.value : "")).trim();
        if (!query) {
            if (lookupErrorText)
                lookupErrorText.textContent = "Enter a threat, attack pattern, or security topic to search.";
            setLookupState("error");
            if (threatLookupInput) threatLookupInput.focus();
            return;
        }

        const btnTextSpan = btnThreatLookup ? btnThreatLookup.querySelector(".btn-text") : null;
        if (btnThreatLookup) btnThreatLookup.disabled = true;
        if (btnTextSpan) btnTextSpan.textContent = "Analyzing...";
        if (loaderThreatLookup) loaderThreatLookup.classList.remove("hidden");
        setLookupState("loading");

        fetch("/api/scan", {
            method: "POST",
            headers: getAuthHeaders(true),
            body: JSON.stringify({ text: query, mode: "awareness" }),
        })
            .then((res) => {
                if (!res.ok) throw new Error("Awareness lookup failed");
                return res.json();
            })
            .then((data) => {
                updateAgentTraceVis(data.agent_trace);

                if (data.intent === "blocked") {
                    if (lookupErrorText) {
                        lookupErrorText.textContent =
                            "Input Guardrail Alert: Unsafe prompt pattern detected and blocked.";
                    }
                    setLookupState("error");
                    return;
                }

                const edu = data.awareness_education;
                if (!edu) {
                    setLookupState("not-found", query);
                    return;
                }

                const qLower = query.toLowerCase();
                const qCompact = qLower.replace(/[\s\-_]+/g, "");
                const metaKey = Object.keys(THREAT_META).find((k) => {
                    const kCompact = k.replace(/[\s\-_]+/g, "");
                    return (
                        qLower.includes(k) ||
                        k.includes(qLower) ||
                        qCompact.includes(kCompact) ||
                        kCompact.includes(qCompact)
                    );
                });
                const meta = metaKey ? THREAT_META[metaKey] : null;
                const displayName = meta ? meta.name : query;

                if (lookupResultName) lookupResultName.textContent = displayName;
                if (lookupResultType) lookupResultType.textContent = meta ? meta.type : "CYBERSECURITY AWARENESS";
                if (lookupResultRisk) lookupResultRisk.textContent = meta ? meta.risk : "HIGH";
                if (lookupResultDesc) lookupResultDesc.textContent = edu.explanation || "";
                if (lookupResultHowItWorks) lookupResultHowItWorks.textContent = edu.attacker_psychology || "";

                if (lookupResultIndicators) {
                    lookupResultIndicators.innerHTML = "";
                    const indicators = meta
                        ? meta.indicators
                        : [
                              "Artificial urgency, fear, or unexpected financial/credential demands.",
                              "Mismatched domains, unverified links, or off-platform chat requests.",
                          ];
                    indicators.forEach((ind) => {
                        const li = document.createElement("li");
                        li.textContent = ind;
                        lookupResultIndicators.appendChild(li);
                    });
                }

                if (lookupResultSafety) {
                    lookupResultSafety.innerHTML = "";
                    (edu.preventive_tips || []).forEach((tip) => {
                        const li = document.createElement("li");
                        li.textContent = tip;
                        lookupResultSafety.appendChild(li);
                    });
                }

                renderAwarenessQuiz(displayName, edu);
                setLookupState("result");
                fetchLearningHistory();
            })
            .catch((err) => {
                console.error("Threat lookup error:", err);
                if (lookupErrorText) lookupErrorText.textContent = "Failed to query Awareness Agent.";
                setLookupState("error");
            })
            .finally(() => {
                if (btnThreatLookup) btnThreatLookup.disabled = false;
                if (btnTextSpan) btnTextSpan.textContent = "Lookup Threat";
                if (loaderThreatLookup) loaderThreatLookup.classList.add("hidden");
            });
    }

    if (btnThreatLookup) btnThreatLookup.addEventListener("click", () => executeThreatLookup());
    if (threatLookupInput) {
        threatLookupInput.addEventListener("input", (e) => setThreatSearchQuery(e.target.value, false));
        threatLookupInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                executeThreatLookup(searchQuery);
            }
        });
    }
    if (btnThreatClear) {
        btnThreatClear.addEventListener("click", () => {
            setThreatSearchQuery("", false);
            if (threatLookupInput) threatLookupInput.focus();
            setLookupState("empty");
        });
    }
    document.querySelectorAll("[data-lookup]").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            const topic = btn.getAttribute("data-lookup");
            if (topic) setThreatSearchQuery(topic, true);
        });
    });

    // -------------------------------------------------------------
    // 8. Interactive Scam Training Simulator (Wired to Real Backend API)
    // -------------------------------------------------------------
    const FALLBACK_SCENARIOS = {
        smishing: [
            {
                id: "scen_smish_1",
                badge: "SMISHING SMS",
                text: "[USPS ALERT] Your package has been held at our regional sorting hub due to an incorrect ZIP code. Please update your address info within 24 hours at http://usps-delivery-status.info/tracking to avoid return-to-sender.",
            },
            {
                id: "scen_smish_2",
                badge: "SMISHING SMS",
                text: "SMS from +1 (800) 555-0144: 'FedEx: Package #84920 delivery failed due to unpaid $2.15 customs fee. Update your address and payment card within 24 hours at: https://fedex-parcel-track.xyz/pay'",
            },
        ],
        job_scam: [
            {
                id: "scen_job_1",
                badge: "JOB OFFER SCAM",
                text: "Greetings! We reviewed your profile on LinkedIn and are pleased to approve you for our remote Data Entry Associate Internship position at $35/hour. To process your equipment stipend check, please message our HR Director on Telegram @GlobalCareersHR.",
            },
            {
                id: "scen_job_2",
                badge: "JOB OFFER SCAM",
                text: "Email from recruitment@techcorp-global-careers.net: 'Congratulations! You have been selected for a Remote Data Entry Specialist role ($45/hr). Purchase a $500 Apple Gift Card and send the claim code to confirm software setup.'",
            },
        ],
        credential_harvesting: [
            {
                id: "scen_harvest_1",
                badge: "ACCOUNT VERIFICATION",
                text: "[Netflix Security Notice] Your subscription billing payment has failed. Your service will be restricted starting tonight. To renew your membership, sign in immediately at http://netflix-billing-portal.com/login.",
            },
            {
                id: "scen_harvest_2",
                badge: "ACCOUNT VERIFICATION",
                text: "Email from IT-Helpdesk@company-security-portal.com: 'Urgent: Your Microsoft 365 password expires in 2 hours. Click here to confirm your current password and 2FA token to retain email access.'",
            },
        ],
        bank_fraud: [
            {
                id: "scen_bank_1",
                badge: "URGENT BANK ALERT",
                text: "CHASE FRAUD ALERT: We detected a suspicious charge of $840.12 at Walmart. If this was NOT you, reply NO or verify your debit card instantly at http://chase-security-restore.xyz/account to prevent card blocking.",
            },
            {
                id: "scen_bank_2",
                badge: "URGENT BANK ALERT",
                text: "Phone call from Spoofed Bank Support: 'An unauthorized $1,450 wire transfer was attempted on your account. To block it, read out the 6-digit passcode we just sent to your phone.'",
            },
        ],
    };

    let currentScenarioId = "scen_smish";
    let currentScenarioIndex = { smishing: 0, job_scam: 0, credential_harvesting: 0, bank_fraud: 0 };

    const simScenarioBox = document.getElementById("sim-scenario-box");
    const simCatBadge = document.getElementById("sim-cat-badge");
    const simScenarioText = document.getElementById("sim-scenario-text");
    const simUserInput = document.getElementById("sim-user-input");
    const simErrorMsg = document.getElementById("sim-error-msg");
    const btnGradeSim = document.getElementById("btn-grade-sim");
    const loaderSim = document.getElementById("loader-sim");
    const btnResetSim = document.getElementById("btn-reset-sim");
    const btnTryAnotherSim = document.getElementById("btn-try-another-sim");

    const simEmptyGrade = document.getElementById("sim-empty-grade");
    const simGradeCard = document.getElementById("sim-grade-card");
    const simGradeCircle = document.getElementById("sim-grade-circle");
    const simGradeScore = document.getElementById("sim-grade-score");
    const simVerdictTitle = document.getElementById("sim-verdict-title");
    const simVerdictDesc = document.getElementById("sim-verdict-desc");
    const simStrengthsList = document.getElementById("sim-strengths-list");
    const simWeaknessList = document.getElementById("sim-weakness-list");
    const simAdviceText = document.getElementById("sim-advice-text");
    const simSteps = document.querySelectorAll(".sim-flow-stepper .sim-step");

    function updateSimStepper(stepNumber) {
        simSteps.forEach((step, idx) => step.classList.toggle("active", idx + 1 <= stepNumber));
    }

    function markActiveSimCategory(cat) {
        document.querySelectorAll(".cat-btn").forEach((btn) => {
            const isMatch = btn.getAttribute("data-cat") === cat;
            btn.classList.toggle("active", isMatch);
            btn.setAttribute("aria-selected", isMatch ? "true" : "false");
        });
    }

    function fetchScenario(category = selectedSimCategory, rotateLocal = false) {
        selectedSimCategory = category || "smishing";
        markActiveSimCategory(selectedSimCategory);

        if (simUserInput) simUserInput.value = "";
        if (simErrorMsg) simErrorMsg.classList.add("hidden");
        if (simGradeCard) simGradeCard.classList.add("hidden");
        if (simEmptyGrade) simEmptyGrade.classList.remove("hidden");

        if (rotateLocal) {
            const list = FALLBACK_SCENARIOS[selectedSimCategory] || FALLBACK_SCENARIOS.smishing;
            currentScenarioIndex[selectedSimCategory] =
                (currentScenarioIndex[selectedSimCategory] + 1) % list.length;
            const picked = list[currentScenarioIndex[selectedSimCategory]];
            currentScenarioId = picked.id;
            if (simCatBadge) simCatBadge.textContent = picked.badge;
            if (simScenarioText) simScenarioText.textContent = picked.text;
            if (simScenarioBox) simScenarioBox.classList.remove("hidden");
            updateSimStepper(1);
            return;
        }

        fetch(`/api/simulator/scenario?category=${encodeURIComponent(selectedSimCategory)}`)
            .then((res) => {
                if (!res.ok) throw new Error("Failed to load scenario");
                return res.json();
            })
            .then((data) => {
                currentScenarioId = data.id || `scen_${selectedSimCategory}`;
                if (simCatBadge) simCatBadge.textContent = (data.category || selectedSimCategory).toUpperCase();
                if (simScenarioText) simScenarioText.textContent = data.scenario_text;
                if (simScenarioBox) simScenarioBox.classList.remove("hidden");
                updateSimStepper(1);
            })
            .catch(() => {
                const list = FALLBACK_SCENARIOS[selectedSimCategory] || FALLBACK_SCENARIOS.smishing;
                const picked = list[currentScenarioIndex[selectedSimCategory] % list.length];
                currentScenarioId = picked.id;
                if (simCatBadge) simCatBadge.textContent = picked.badge;
                if (simScenarioText) simScenarioText.textContent = picked.text;
                if (simScenarioBox) simScenarioBox.classList.remove("hidden");
                updateSimStepper(1);
            });
    }

    function renderSimGradeResult(result) {
        if (simGradeScore) simGradeScore.textContent = result.score;
        if (simVerdictTitle) simVerdictTitle.textContent = result.verdict;
        if (simVerdictDesc) simVerdictDesc.textContent = result.desc;

        if (simGradeCircle) {
            if (result.score >= 80) {
                simGradeCircle.style.borderColor = "var(--primary-neon)";
                simGradeCircle.style.color = "var(--primary-neon)";
            } else if (result.score >= 60) {
                simGradeCircle.style.borderColor = "var(--accent-yellow)";
                simGradeCircle.style.color = "var(--accent-yellow)";
            } else {
                simGradeCircle.style.borderColor = "var(--accent-red)";
                simGradeCircle.style.color = "var(--accent-red)";
            }
        }

        if (simStrengthsList) {
            simStrengthsList.innerHTML = "";
            (result.strengths || []).forEach((str) => {
                const li = document.createElement("li");
                li.textContent = str;
                simStrengthsList.appendChild(li);
            });
        }
        if (simWeaknessList) {
            simWeaknessList.innerHTML = "";
            (result.weaknesses || []).forEach((weak) => {
                const li = document.createElement("li");
                li.textContent = weak;
                simWeaknessList.appendChild(li);
            });
        }
        if (simAdviceText) {
            simAdviceText.textContent = Array.isArray(result.recommendations)
                ? result.recommendations.join(" ")
                : result.recommendations || "";
        }

        if (simEmptyGrade) simEmptyGrade.classList.add("hidden");
        if (simGradeCard) simGradeCard.classList.remove("hidden");
        updateSimStepper(4);
    }

    function submitSimGrading() {
        if (simErrorMsg) simErrorMsg.classList.add("hidden");
        const responseText = (simUserInput ? simUserInput.value : "").trim();
        if (!responseText) {
            if (simErrorMsg) {
                simErrorMsg.textContent =
                    "Please enter how you would respond to this scenario before submitting for grading.";
                simErrorMsg.classList.remove("hidden");
            }
            if (simUserInput) simUserInput.focus();
            return;
        }

        const currentScenarioText = simScenarioText ? simScenarioText.textContent : "";
        const btnTextSpan = btnGradeSim ? btnGradeSim.querySelector(".btn-text") : null;
        if (btnGradeSim) btnGradeSim.disabled = true;
        if (btnTextSpan) btnTextSpan.textContent = "Grading Response...";
        if (loaderSim) loaderSim.classList.remove("hidden");
        updateSimStepper(3);

        fetch("/api/simulator/grade", {
            method: "POST",
            headers: getAuthHeaders(true),
            body: JSON.stringify({
                scenario_id: currentScenarioId,
                scenario_text: currentScenarioText,
                user_response: responseText,
            }),
        })
            .then((res) => {
                if (!res.ok) throw new Error("Simulator API returned status " + res.status);
                return res.json();
            })
            .then((data) => {
                const desc =
                    data.score >= 80
                        ? "Your response demonstrated strong security awareness and safe containment."
                        : data.score >= 60
                        ? "You avoided immediate compromise, but adding explicit block/report actions is recommended."
                        : "Your response would expose your account or device to the scammer.";
                renderSimGradeResult({
                    score: data.score,
                    verdict: data.verdict || "GRADED",
                    desc,
                    strengths: data.strengths || [],
                    weaknesses: data.weaknesses || [],
                    recommendations: data.recommendations || [],
                });
            })
            .catch((err) => {
                console.error("Simulator grading error:", err);
                if (simErrorMsg) {
                    simErrorMsg.textContent = "Failed to grade response from backend API. Please try again.";
                    simErrorMsg.classList.remove("hidden");
                }
            })
            .finally(() => {
                if (btnGradeSim) btnGradeSim.disabled = false;
                if (btnTextSpan) btnTextSpan.textContent = "Submit Response for AI Grading";
                if (loaderSim) loaderSim.classList.add("hidden");
            });
    }

    document.querySelectorAll(".cat-btn").forEach((btn) => {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            const cat = btn.getAttribute("data-cat");
            if (cat) fetchScenario(cat, false);
        });
    });

    if (simUserInput) {
        simUserInput.addEventListener("input", () => {
            updateSimStepper(simUserInput.value.trim().length > 0 ? 2 : 1);
        });
    }
    if (btnGradeSim) {
        btnGradeSim.addEventListener("click", (e) => {
            e.preventDefault();
            submitSimGrading();
        });
    }
    if (btnResetSim) {
        btnResetSim.addEventListener("click", (e) => {
            e.preventDefault();
            fetchScenario(selectedSimCategory, true);
        });
    }
    if (btnTryAnotherSim) {
        btnTryAnotherSim.addEventListener("click", (e) => {
            e.preventDefault();
            fetchScenario(selectedSimCategory, true);
        });
    }

    fetchScenario("smishing", false);

    // -------------------------------------------------------------
    // 9. Authentication Modal & Session Management
    // -------------------------------------------------------------
    const authModal = document.getElementById("auth-modal");
    const btnAuthClose = document.getElementById("btn-auth-close");
    const btnTopbarLogout = document.getElementById("btn-topbar-logout");
    const userNameDisplay = document.getElementById("user-name-display");
    const userRoleDisplay = document.getElementById("user-role-display");

    if (btnAuthClose) btnAuthClose.addEventListener("click", closeAuthModal);
    if (authModal) {
        authModal.addEventListener("click", (e) => {
            if (e.target === authModal) closeAuthModal();
        });
    }
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") closeAuthModal();
    });

    // Intercept Topbar Auth & Nav Buttons so they never trigger 404s
    document.getElementById("btn-nav-login")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("login");
    });
    document.getElementById("btn-nav-signup")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("register");
    });
    document.getElementById("btn-nav-getstarted")?.addEventListener("click", (e) => {
        e.preventDefault();
        showWorkspacePanel("phishing", true);
    });
    document.getElementById("btn-nav-dash")?.addEventListener("click", (e) => {
        e.preventDefault();
        showWorkspacePanel("phishing", true);
    });
    document.getElementById("btn-nav-settings")?.addEventListener("click", (e) => {
        e.preventDefault();
        showWorkspacePanel("settings", true);
    });

    // Modal internal view links
    document.getElementById("link-goto-register")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("register");
    });
    document.getElementById("link-goto-login")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("login");
    });
    document.getElementById("link-goto-forgot")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("forgot");
    });
    document.getElementById("link-forgot-back-login")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("login");
    });
    document.getElementById("link-forgot-goto-reset")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("reset");
    });
    document.getElementById("link-reset-back-login")?.addEventListener("click", (e) => {
        e.preventDefault();
        openAuthModal("login");
    });
    document.getElementById("btn-login-guest")?.addEventListener("click", () => {
        closeAuthModal();
        enterGuestSandbox();
    });
    document.getElementById("btn-success-goto-dash")?.addEventListener("click", () => {
        closeAuthModal();
        showWorkspacePanel("phishing", true);
    });
    document.getElementById("btn-verify-goto-login")?.addEventListener("click", () => {
        openAuthModal("login");
    });

    // Password visibility toggles
    function setupPasswordToggle(btnId, inputId) {
        const btn = document.getElementById(btnId);
        const input = document.getElementById(inputId);
        if (btn && input) {
            btn.addEventListener("click", () => {
                const isPwd = input.type === "password";
                input.type = isPwd ? "text" : "password";
                btn.textContent = isPwd ? "🙈" : "👁️";
            });
        }
    }
    setupPasswordToggle("btn-toggle-login-pwd", "login-password");
    setupPasswordToggle("btn-toggle-reg-pwd", "reg-password");

    // Password strength live validator
    const regPasswordInput = document.getElementById("reg-password");
    const regPwdBar = document.getElementById("reg-pwd-bar");
    const regPwdLabel = document.getElementById("reg-pwd-label");

    if (regPasswordInput) {
        regPasswordInput.addEventListener("input", () => {
            const val = regPasswordInput.value;
            const rules = {
                "rule-len": val.length >= 8,
                "rule-upper": /[A-Z]/.test(val),
                "rule-lower": /[a-z]/.test(val),
                "rule-num": /[0-9]/.test(val),
                "rule-spec": /[@$!%*?&#^()_\-+=\[\]{}|;:,.<>/]/.test(val),
            };
            Object.entries(rules).forEach(([id, valid]) => {
                document.getElementById(id)?.classList.toggle("valid", valid);
            });
            const score = Object.values(rules).filter(Boolean).length;
            if (regPwdBar && regPwdLabel) {
                if (val.length === 0) {
                    regPwdBar.className = "pwd-strength-bar";
                    regPwdLabel.textContent = "Password Strength";
                } else if (score <= 2) {
                    regPwdBar.className = "pwd-strength-bar weak";
                    regPwdLabel.textContent = "Weak Password";
                } else if (score <= 4) {
                    regPwdBar.className = "pwd-strength-bar medium";
                    regPwdLabel.textContent = "Medium Password";
                } else {
                    regPwdBar.className = "pwd-strength-bar strong";
                    regPwdLabel.textContent = "Strong Password";
                }
            }
        });
    }

    function refreshProfileStats() {
        const profTheme = document.getElementById("prof-stat-theme");
        if (profTheme) profTheme.textContent = (activeTheme || "navy").toUpperCase();
        if (accessMode !== "authenticated") return;
        fetch("/api/history", { headers: getAuthHeaders(false) })
            .then((r) => r.json())
            .then((items) => {
                const el = document.getElementById("prof-stat-scans");
                if (el && Array.isArray(items)) el.textContent = items.length;
            })
            .catch(() => {});
        fetch("/api/learning", { headers: getAuthHeaders(false) })
            .then((r) => r.json())
            .then((items) => {
                const el = document.getElementById("prof-stat-quizzes");
                if (el && Array.isArray(items)) {
                    el.textContent = items.filter((i) => i.quiz_passed).length;
                }
            })
            .catch(() => {});
    }

    function populateSessionInspector(user, session) {
        const setTxt = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val || "—";
        };
        setTxt("prof-avatar-lg", (user?.name || "U").charAt(0).toUpperCase());
        setTxt("prof-full-name", user?.name || "User");
        setTxt("prof-email-sub", user?.email || "");
        setTxt("prof-role-badge", user?.role || "Student Account");
        setTxt("prof-status-badge", (user?.account_status || "active").toUpperCase() + " ACCOUNT");
        setTxt("prof-stat-theme", (user?.theme_preference || activeTheme || "navy").toUpperCase());

        setTxt("sess-user-id", user?.id);
        setTxt("sess-email", user?.email);
        setTxt("sess-username", user?.username);
        setTxt("sess-created-at", user?.created_at);
        setTxt("sess-last-login", user?.last_login);
        setTxt("sess-type", session?.session_type || "Stateless HS256 JWT (Browser Storage)");
        setTxt("sess-jti", session?.token_id);
        setTxt("sess-expires", session?.expires_at);
        setTxt("sess-storage", session?.storage_engine || "Local JSON Flat Files (backend/data/users.json)");
    }

    function updateUIAuthState(user, session = null) {
        currentUser = user;
        currentSession = session;
        const unauthGroup = document.getElementById("unauth-group");
        const authUserGroup = document.getElementById("auth-user-group");
        const userAvatarCircle = document.getElementById("user-avatar-circle");

        if (user) {
            if (userNameDisplay) userNameDisplay.textContent = user.name;
            if (userRoleDisplay) userRoleDisplay.textContent = user.role || "Student Account";
            if (userAvatarCircle) userAvatarCircle.textContent = (user.name || "U").charAt(0).toUpperCase();
            if (unauthGroup) unauthGroup.classList.add("hidden");
            if (authUserGroup) authUserGroup.classList.remove("hidden");
            if (user.theme_preference) setApplicationTheme(user.theme_preference, false);
            populateSessionInspector(user, session);
            applyWorkspaceAccessMode("authenticated");
        } else {
            if (userNameDisplay) userNameDisplay.textContent = "Guest Mode";
            if (userRoleDisplay) userRoleDisplay.textContent = "Guest Sandbox";
            if (userAvatarCircle) userAvatarCircle.textContent = "G";
            if (unauthGroup) unauthGroup.classList.remove("hidden");
            if (authUserGroup) authUserGroup.classList.add("hidden");
            populateSessionInspector(null, null);
            if (sessionStorage.getItem("cybershield_guest_sandbox") === "true") {
                applyWorkspaceAccessMode("guest");
            } else {
                applyWorkspaceAccessMode("landing");
            }
        }
    }

    // Login Form
    const formLogin = document.getElementById("form-login");
    const loginErrorMsg = document.getElementById("login-error-msg");
    const btnLoginSubmit = document.getElementById("btn-login-submit");

    if (formLogin) {
        formLogin.addEventListener("submit", (e) => {
            e.preventDefault();
            const identifier = document.getElementById("login-email")?.value.trim() || "";
            const password = document.getElementById("login-password")?.value || "";

            if (!identifier || !password) {
                if (loginErrorMsg) {
                    loginErrorMsg.textContent = "Please enter both email/username and password.";
                    loginErrorMsg.classList.remove("hidden");
                }
                return;
            }
            if (loginErrorMsg) loginErrorMsg.classList.add("hidden");
            if (btnLoginSubmit) btnLoginSubmit.disabled = true;

            fetch("/api/auth/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ login_identifier: identifier, password }),
            })
                .then((res) => res.json().then((body) => ({ status: res.status, body })))
                .then(({ status, body }) => {
                    if (status === 200 && body.data) {
                        resetWorkspaceUI();
                        localStorage.setItem(AUTH_TOKEN_KEY, body.data.token);
                        sessionStorage.removeItem("cybershield_guest_sandbox");
                        closeAuthModal();
                        showToast(`Welcome back, ${body.data.user.name}!`);
                        checkAuthStatus(true);
                    } else {
                        const detail = body.detail || "Invalid credentials or account locked.";
                        if (loginErrorMsg) {
                            loginErrorMsg.textContent = detail;
                            loginErrorMsg.classList.remove("hidden");
                        }
                        showToast(detail, "error");
                    }
                })
                .catch(() => {
                    if (loginErrorMsg) {
                        loginErrorMsg.textContent = "Server connection failure. Please check your network.";
                        loginErrorMsg.classList.remove("hidden");
                    }
                })
                .finally(() => {
                    if (btnLoginSubmit) btnLoginSubmit.disabled = false;
                });
        });
    }

    // Register Form
    const formRegister = document.getElementById("form-register");
    const regErrorMsg = document.getElementById("reg-error-msg");
    const btnRegSubmit = document.getElementById("btn-reg-submit");

    if (formRegister) {
        formRegister.addEventListener("submit", (e) => {
            e.preventDefault();
            const name = document.getElementById("reg-name")?.value.trim() || "";
            const email = document.getElementById("reg-email")?.value.trim() || "";
            const username = document.getElementById("reg-username")?.value.trim() || "";
            const password = document.getElementById("reg-password")?.value || "";
            const confirmPassword = document.getElementById("reg-confirm-password")?.value || "";
            const termsChecked = document.getElementById("reg-terms")?.checked;

            const showRegErr = (msg) => {
                if (regErrorMsg) {
                    regErrorMsg.textContent = msg;
                    regErrorMsg.classList.remove("hidden");
                }
            };

            if (!name || !email || !password || !confirmPassword) return showRegErr("Please fill out all required fields.");
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return showRegErr("Please enter a valid email address.");
            if (password.length < 8) return showRegErr("Password must be at least 8 characters long.");
            if (password !== confirmPassword) return showRegErr("Passwords do not match.");
            if (!termsChecked) return showRegErr("You must accept the Terms & Privacy Policy.");

            if (regErrorMsg) regErrorMsg.classList.add("hidden");
            if (btnRegSubmit) btnRegSubmit.disabled = true;

            fetch("/api/auth/register", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ name, email, username: username || null, password }),
            })
                .then((res) => res.json().then((body) => ({ status: res.status, body })))
                .then(({ status, body }) => {
                    if (status === 200 && body.data) {
                        showToast("Account created! Please sign in with your credentials.");
                        openAuthModal("login");
                        const loginEmailInput = document.getElementById("login-email");
                        if (loginEmailInput) loginEmailInput.value = email;
                    } else {
                        const detail = body.detail || "Registration failed.";
                        showRegErr(detail);
                        showToast(detail, "error");
                    }
                })
                .catch(() => showRegErr("Server connection failure. Please try again."))
                .finally(() => {
                    if (btnRegSubmit) btnRegSubmit.disabled = false;
                });
        });
    }

    // Forgot Password Form + Direct Jump to Reset Password View
    const formForgot = document.getElementById("form-forgot");
    const forgotSuccessMsg = document.getElementById("forgot-success-msg");
    const forgotErrorMsg = document.getElementById("forgot-error-msg");
    const btnGotoReset = document.getElementById("btn-goto-reset");
    let lastResetEmail = "";
    let lastResetToken = "";

    if (formForgot) {
        formForgot.addEventListener("submit", (e) => {
            e.preventDefault();
            const email = document.getElementById("forgot-email")?.value.trim() || "";
            if (!email) return;

            fetch("/api/auth/forgot-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email }),
            })
                .then((res) => res.json())
                .then((data) => {
                    lastResetEmail = email;
                    lastResetToken = data.reset_token || "";
                    if (forgotSuccessMsg) {
                        forgotSuccessMsg.innerHTML = `<strong>Reset Code Generated:</strong> ${escapeHtml(data.message)}<br><small>Local Demo Reset Token: <code>${escapeHtml(data.reset_token || "No matching account")}</code></small>`;
                        forgotSuccessMsg.classList.remove("hidden");
                    }
                    if (forgotErrorMsg) forgotErrorMsg.classList.add("hidden");
                    if (btnGotoReset && data.reset_token) btnGotoReset.classList.remove("hidden");
                    showToast("Password reset code generated.");
                })
                .catch(() => showToast("Failed to request password reset.", "error"));
        });
    }

    if (btnGotoReset) {
        btnGotoReset.addEventListener("click", () => {
            openAuthModal("reset");
            const resetEmailEl = document.getElementById("reset-email");
            const resetCodeEl = document.getElementById("reset-code");
            if (resetEmailEl && lastResetEmail) resetEmailEl.value = lastResetEmail;
            if (resetCodeEl && lastResetToken) resetCodeEl.value = lastResetToken;
        });
    }

    // Reset Password Form
    const formReset = document.getElementById("form-reset");
    const resetErrorMsg = document.getElementById("reset-error-msg");

    if (formReset) {
        formReset.addEventListener("submit", (e) => {
            e.preventDefault();
            const email = document.getElementById("reset-email")?.value.trim() || "";
            const token = document.getElementById("reset-code")?.value.trim() || "";
            const newPassword = document.getElementById("reset-new-password")?.value || "";

            fetch("/api/auth/reset-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email, token, new_password: newPassword }),
            })
                .then((res) => res.json().then((body) => ({ status: res.status, body })))
                .then(({ status, body }) => {
                    if (status === 200) {
                        showToast("Password reset successfully! Sign in with your new password.");
                        openAuthModal("login");
                    } else if (resetErrorMsg) {
                        resetErrorMsg.textContent = body.detail || "Password reset failed.";
                        resetErrorMsg.classList.remove("hidden");
                    }
                })
                .catch(() => showToast("Error resetting password.", "error"));
        });
    }

    // Logout Handler (Revokes JWT server-side AND wipes all visible user scan/trace DOM state!)
    if (btnTopbarLogout) {
        btnTopbarLogout.addEventListener("click", () => {
            const authHeaders = getAuthHeaders(false);
            fetch("/api/auth/logout", { method: "POST", headers: authHeaders }).catch(() => {});
            clearAuthToken();
            sessionStorage.removeItem("cybershield_guest_sandbox");
            resetWorkspaceUI();
            updateUIAuthState(null, null);
            showToast("Logged out successfully. Session cleared.");
        });
    }

    function checkAuthStatus(scrollToDashboard = false) {
        const token = getAuthToken();
        if (!token) {
            updateUIAuthState(null, null);
            fetchHistory();
            fetchLearningHistory();
            return;
        }

        fetch("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } })
            .then((res) => res.json())
            .then((data) => {
                if (data.authenticated && data.user) {
                    updateUIAuthState(data.user, data.session || null);
                    fetchHistory();
                    fetchLearningHistory();
                    renderThreatIntel();
                    if (scrollToDashboard) showWorkspacePanel("dashboard", true);
                } else {
                    clearAuthToken();
                    updateUIAuthState(null, null);
                    fetchHistory();
                    fetchLearningHistory();
                }
            })
            .catch(() => updateUIAuthState(null, null));
    }

    // -------------------------------------------------------------
    // 10. Navbar, Dropdown, Mobile Drawer, Scroll & Architecture Hover
    // -------------------------------------------------------------
    const saasHeader = document.getElementById("saas-header");
    window.addEventListener("scroll", () => {
        if (window.scrollY > 20) saasHeader?.classList.add("scrolled");
        else saasHeader?.classList.remove("scrolled");
    });

    const solutionsToggle = document.getElementById("solutions-toggle");
    const solutionsMenu = document.getElementById("solutions-menu");
    if (solutionsToggle && solutionsMenu) {
        solutionsToggle.addEventListener("click", (e) => {
            e.stopPropagation();
            const isOpen = solutionsMenu.classList.contains("show");
            solutionsMenu.classList.toggle("show");
            solutionsToggle.setAttribute("aria-expanded", String(!isOpen));
        });
        document.addEventListener("click", (e) => {
            if (!solutionsToggle.contains(e.target) && !solutionsMenu.contains(e.target)) {
                solutionsMenu.classList.remove("show");
                solutionsToggle.setAttribute("aria-expanded", "false");
            }
        });
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                solutionsMenu.classList.remove("show");
                solutionsToggle.setAttribute("aria-expanded", "false");
            }
        });
    }

    const mobileHamburger = document.getElementById("mobile-hamburger");
    const saasNavMenu = document.getElementById("saas-nav-menu");
    if (mobileHamburger && saasNavMenu) {
        mobileHamburger.addEventListener("click", () => {
            const isOpen = mobileHamburger.classList.contains("open");
            mobileHamburger.classList.toggle("open", !isOpen);
            saasNavMenu.classList.toggle("open", !isOpen);
            saasNavMenu.classList.toggle("mobile-open", !isOpen);
            mobileHamburger.setAttribute("aria-expanded", String(!isOpen));
        });
    }

    // Global data-tab-target & section link routing
    document.querySelectorAll("[data-tab-target]").forEach((el) => {
        el.addEventListener("click", () => {
            const target = el.getAttribute("data-tab-target");
            if (target) showWorkspacePanel(target, true);
        });
    });

    document.querySelectorAll(".dropdown-item").forEach((item) => {
        item.addEventListener("click", () => {
            solutionsMenu?.classList.remove("show");
            solutionsToggle?.setAttribute("aria-expanded", "false");
            const href = item.getAttribute("href");
            if (href === "#sim-section") showWorkspacePanel("simulator", true);
            else if (href === "#intel-section") showWorkspacePanel("intel", true);
        });
    });

    // Architecture Diagram Hover Inspector (All 5 Real Agents + Input/Output)
    const AGENT_HOVER_DATA = {
        user: {
            name: "User Input Node",
            role: "Client Trigger",
            purpose: "Submits raw email, SMS text, URL, or cybersecurity learning topic to CyberShield AI.",
            input: "Raw text message, URL, or security topic",
            output: "POST /api/scan JSON request payload",
        },
        coordinator: {
            name: "Coordinator Agent",
            role: "Central Orchestrator (coordinator_agent.py)",
            purpose: "Runs SecurityManager input guardrails (injection block + PII redaction), checks JSON memory for similar threats, enforces HITL clearance on high-risk TLDs, and routes to specialist sub-agents.",
            input: "Sanitized user request payload",
            output: "CoordinatorResponse with agent trace & routed payload",
        },
        phishing: {
            name: "Phishing Agent",
            role: "Message Threat Analyst (phishing_agent.py)",
            purpose: "Invokes MCP threat_pattern_analyzer over stdio and scores emails/SMS for urgency, credential harvesting, fake jobs, and brand impersonation.",
            input: "Sanitized email or SMS text",
            output: "PhishingAnalysis (risk score 0-100, evidence, safe recommendation)",
        },
        url: {
            name: "URL Security Agent",
            role: "Passive Link Inspector (url_agent.py)",
            purpose: "Invokes MCP url_reputation_checker over stdio to detect high-risk TLDs, leetspeak typosquatting, subdomain stacking, raw IP hosts, and URL shorteners without opening the page.",
            input: "Target URL string",
            output: "URLReputation (domain, risk score 0-100, patterns, safe alternative)",
        },
        awareness: {
            name: "Cyber Awareness Agent",
            role: "Security Educator (awareness_agent.py)",
            purpose: "Queries MCP security_knowledge_search over stdio to explain attacker psychology in plain language, list preventive tips, and generate interactive comprehension quizzes.",
            input: "Cybersecurity threat topic",
            output: "AwarenessEducation (explanation, psychology, tips, 4-option quiz)",
        },
        report: {
            name: "Report Agent",
            role: "Audit Synthesizer (report_agent.py)",
            purpose: "Sanitizes query content, applies output guardrails, and compiles scan results and execution traces into downloadable Markdown security audit reports with UTC timestamps.",
            input: "Scan scorecard & execution trace",
            output: "Downloadable Markdown (.md) audit report",
        },
        insights: {
            name: "Verified Security Response",
            role: "Validated UI Scorecard",
            purpose: "Displays risk badge, quantitative score, memory match alert, evidence list, defensive recommendations, and one-click report download.",
            input: "Validated sub-agent response",
            output: "Interactive dashboard result card",
        },
    };

    const detailName = document.getElementById("detail-agent-name");
    const detailRole = document.getElementById("detail-agent-role");
    const detailPurpose = document.getElementById("detail-agent-purpose");
    const detailInput = document.getElementById("detail-agent-input");
    const detailOutput = document.getElementById("detail-agent-output");

    document.querySelectorAll(".arch-node").forEach((node) => {
        node.addEventListener("mouseenter", () => {
            const data = AGENT_HOVER_DATA[node.getAttribute("data-agent")];
            if (!data) return;
            if (detailName) detailName.textContent = data.name;
            if (detailRole) detailRole.textContent = data.role;
            if (detailPurpose) detailPurpose.textContent = data.purpose;
            if (detailInput) detailInput.textContent = data.input;
            if (detailOutput) detailOutput.textContent = data.output;
        });
    });

    // Scroll Reveal Observer & Metrics Count-Up
    if ("IntersectionObserver" in window) {
        const revealObserver = new IntersectionObserver(
            (entries, observer) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        entry.target.classList.add("revealed");
                        observer.unobserve(entry.target);
                    }
                });
            },
            { threshold: 0.12 }
        );
        document.querySelectorAll(".reveal-on-scroll, .stagger-reveal").forEach((el) =>
            revealObserver.observe(el)
        );

        const glanceSection = document.getElementById("metrics-glance");
        if (glanceSection) {
            let animated = false;
            const counterObserver = new IntersectionObserver(
                (entries) => {
                    entries.forEach((entry) => {
                        if (entry.isIntersecting && !animated) {
                            animated = true;
                            document.querySelectorAll(".glance-counter").forEach((counter) => {
                                const target = parseInt(counter.getAttribute("data-target") || "0", 10);
                                const steps = 30;
                                const inc = target / steps;
                                let current = 0;
                                const timer = setInterval(() => {
                                    current += inc;
                                    if (current >= target) {
                                        counter.textContent = target;
                                        clearInterval(timer);
                                    } else {
                                        counter.textContent = Math.floor(current);
                                    }
                                }, 30);
                            });
                        }
                    });
                },
                { threshold: 0.2 }
            );
            counterObserver.observe(glanceSection);
        }
    } else {
        document.querySelectorAll(".reveal-on-scroll, .stagger-reveal").forEach((el) =>
            el.classList.add("revealed")
        );
    }

    // SPA Route & Hash Dispatcher
    function handleRoute() {
        const path = window.location.pathname;
        const hash = window.location.hash;

        if (path === "/dashboard" || hash === "#dashboard" || hash === "#app-workspace") {
            showWorkspacePanel("phishing", true);
        } else if (path === "/settings" || hash === "#settings" || hash === "#settings-section") {
            showWorkspacePanel("settings", true);
        } else if (path === "/scam-simulator" || hash === "#scam-simulator" || hash === "#sim-section") {
            showWorkspacePanel("simulator", true);
        } else if (path === "/threat-intel" || hash === "#threat-intel" || hash === "#intel-section") {
            showWorkspacePanel("intel", true);
        } else if (path === "/login" || hash === "#login") {
            openAuthModal("login");
        } else if (path === "/signup" || hash === "#signup") {
            openAuthModal("register");
        } else if (hash === "#forgot") {
            openAuthModal("forgot");
        } else if (hash === "#reset") {
            openAuthModal("reset");
        }
    }

    window.addEventListener("popstate", handleRoute);
    window.addEventListener("hashchange", handleRoute);
    handleRoute();

    // Initial Startup Sync
    checkAuthStatus();
    fetchHistory();
    fetchLearningHistory();
    renderThreatIntel();
});
