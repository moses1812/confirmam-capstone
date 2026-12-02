// ==========================================
// 0. API HELPERS (talks to the ConfirmAm FastAPI backend)
// ==========================================
// Served by the backend (http://127.0.0.1:8000/) -> same origin. Opened any other way (Live Server, file) -> call the backend directly.
const API_BASE = location.protocol.startsWith("http") ? "" : "http://127.0.0.1:8000";
const TOKEN_KEY = "confirmam_admin_token";

// Escape anything that came from users before putting it into innerHTML (prevents XSS).
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}



async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {})
  };

  const token = sessionStorage.getItem(TOKEN_KEY);

  if (token) {
    headers["Authorization"] = "Bearer " + token;
  }

  let res;

  try {
    res = await fetch(API_BASE + path, {
      ...options,
      headers
    });
  } catch (e) {
    throw new Error(
      "Cannot reach the Confirm Am server. Make sure the backend is running."
    );
  }

  const isAuthEndpoint =
    path === "/api/v1/admin/login" ||
    path === "/api/v1/admin/verify-otp";

  if (
    res.status === 401 &&
    path.startsWith("/api/v1/admin") &&
    !isAuthEndpoint
  ) {
    sessionStorage.removeItem(TOKEN_KEY);
    showAdminLogin();
    throw new Error("Session expired. Please sign in again.");
  }

  if (!res.ok) {
    let msg = "Request failed (" + res.status + ")";

    try {
      const body = await res.json();

      if (typeof body.detail === "string") {
        msg = body.detail;
      } else if (Array.isArray(body.detail)) {
        msg = "Please check your input and try again.";
      }
    } catch (_) {}

    throw new Error(msg);
  }

  return res.status === 204 ? null : res.json();
}



// ==========================================
// 1. SAMPLE SCAM LOADER (index.html)
// ==========================================
function loadSampleScam() {
  const inputBox = document.getElementById("scanInput");
  if (inputBox) {
    inputBox.value =
      "URGENT: Dear Customer, your GTBank account will be blocked today. Verify your BVN and OTP immediately at http://gtb-security-update.xyz to avoid suspension.";
  }
}

// ==========================================
// 2. UNIFIED FRAUD SCANNER (index.html) -> POST /api/v1/scan
// ==========================================
async function runConfirmAm() {
  const input = document.getElementById("scanInput").value.trim();
  if (!input) {
    alert("Please paste a link, message, or phone number first!");
    return;
  }

  const btn = document.querySelector('button[onclick="runConfirmAm()"]');
  const idleText = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Checking..."; }

  let data;
  try {
    data = await api("/api/v1/scan", { method: "POST", body: JSON.stringify({ input }) });
  } catch (err) {
    alert(err.message);
    return;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = idleText; }
  }

  const level = data.risk_level;
  const score = data.risk_score;
  const flags = [...new Set(data.signals.map((s) => s.detail))];
  const advice = data.recommendations;
  // Display detected input type and risk level
const inputTypeElement = document.getElementById("detectedInputType");
const riskLevelElement = document.getElementById("detectedRiskLevel");
const providersElement = document.getElementById("providersUsed");

if (inputTypeElement) {
  inputTypeElement.textContent = data.input_type || "Unknown";
}

if (riskLevelElement) {
  riskLevelElement.textContent = level.toUpperCase();
}

if (providersElement) {
  providersElement.innerHTML = data.providers_used
    .map(provider => `
      <span class="bg-slate-800 text-emerald-400 text-xs px-3 py-1 rounded-full">
        ${esc(provider)}
      </span>
    `).join("");
}

 const resultBox = document.getElementById("resultBox");
const verdictTitle = document.getElementById("verdictTitle");
const riskScoreBadge = document.getElementById("riskScoreBadge");
const riskScoreElement = document.getElementById("riskScore");

resultBox.classList.remove("hidden");

if (riskScoreBadge) {
    riskScoreBadge.textContent = score + "%";
}

if (riskScoreElement) {
    riskScoreElement.textContent = score + "%";
}

verdictTitle.textContent = data.verdict;

  const color = level === "high" || level === "critical" ? "red" : level === "medium" ? "amber" : "emerald";
  verdictTitle.className = `text-2xl font-extrabold text-${color}-400`;
  riskScoreBadge.className = `text-3xl font-black text-${color}-400`;

  if (color === "emerald" && flags.length === 0) {
    flags.push("No common phishing keywords, suspicious domains, or blacklisted indicators detected.");
  }

  document.getElementById("flagsList").innerHTML = flags.map((f) => `<li>${esc(f)}</li>`).join("");
  document.getElementById("adviceList").innerHTML = advice.map((a) => `<li>${esc(a)}</li>`).join("");
  resultBox.scrollIntoView({ behavior: "smooth" });
}

// ==========================================
// 3. SUBMIT SCAM REPORT (report.html) -> POST /api/v1/reports
// ==========================================
async function submitScamReport(event) {
  event.preventDefault();

  const payload = {
    category: document.getElementById("scamCategory").value,
    indicator: document.getElementById("scamIndicator").value.trim(),
    details: document.getElementById("scamDetails").value.trim(),
  };

  try {
    await api("/api/v1/reports", { method: "POST", body: JSON.stringify(payload) });
  } catch (err) {
    alert(err.message);
    return;
  }

  document.getElementById("scamReportForm").reset();
  document.getElementById("reportSuccess").classList.remove("hidden");
}


// ==========================================
// 4. ADMIN DASHBOARD (admin.html)
// ==========================================

let adminChallengeId = null;
let reportFilter = "Pending";

function showAdminLogin() {
  const login = document.getElementById("adminLoginBox");
  const otp = document.getElementById("adminOTPBox");
  const dash = document.getElementById("adminDashboardContent");
  const signOut = document.getElementById("signOutLink");
  const passwordChange = document.getElementById("adminPasswordChangeBox");
if (passwordChange) passwordChange.classList.add("hidden");

  if (login) login.classList.remove("hidden");
  if (otp) otp.classList.add("hidden");
  if (dash) dash.classList.add("hidden");
  if (signOut) signOut.classList.add("hidden");

  adminChallengeId = null;
}

function showAdminOTP() {
  document.getElementById("adminLoginBox").classList.add("hidden");
  document.getElementById("adminOTPBox").classList.remove("hidden");
  document.getElementById("adminDashboardContent").classList.add("hidden");
  document.getElementById("adminPasswordChangeBox").classList.add("hidden");

  document.getElementById("adminOTP").value = "";
  document.getElementById("adminOTPMessage").textContent = "";
}

function showAdminDashboard() {
  document.getElementById("adminLoginBox").classList.add("hidden");
  document.getElementById("adminOTPBox").classList.add("hidden");
  document.getElementById("adminDashboardContent").classList.remove("hidden");
  document.getElementById("adminPasswordChangeBox").classList.add("hidden");

  const signOut = document.getElementById("signOutLink");
  if (signOut) signOut.classList.remove("hidden");
}


function showAdminPasswordChange() {
  document.getElementById("adminLoginBox").classList.add("hidden");
  document.getElementById("adminOTPBox").classList.add("hidden");
  document.getElementById("adminDashboardContent").classList.add("hidden");
  document.getElementById("adminPasswordChangeBox").classList.remove("hidden");

  document.getElementById("adminPasswordChangeForm").reset();
  document.getElementById("adminPasswordChangeMessage").textContent = "";

  const signOut = document.getElementById("signOutLink");
  if (signOut) signOut.classList.remove("hidden");
  }

// STEP 1: Verify email and password, then request OTP.
async function handleAdminLogin(event) {
  event.preventDefault();

  const email = document.getElementById("adminEmail").value.trim();
  const password = document.getElementById("adminPassword").value;
  const button = document.getElementById("adminLoginBtn");
  const message = document.getElementById("adminLoginMessage");

  message.textContent = "";
  button.disabled = true;
  button.textContent = "Sending verification code...";

  try {
    const data = await api("/api/v1/admin/login", {
      method: "POST",
      body: JSON.stringify({ email, password })
    });

        document.getElementById("adminPassword").value = "";
    document.getElementById("adminLoginForm").reset();

    if (data.token) {
      sessionStorage.setItem(TOKEN_KEY, data.token);
      adminChallengeId = null;
      if (data.must_change_password === true) {
        showAdminPasswordChange();
      } else {
        showAdminDashboard();
        await loadAdminReports();
      }
      return;
    }

    adminChallengeId = data.challenge_id;
    showAdminOTP();


  } catch (err) {
    message.textContent = err.message;
  } finally {
    button.disabled = false;
    button.textContent = "Continue";
  }
}

// STEP 2: Verify OTP and receive authenticated session.
async function verifyAdminOTP(event) {
  event.preventDefault();

  if (!adminChallengeId) {
    showAdminLogin();
    return;
  }

  const otp = document.getElementById("adminOTP").value.trim();
  const button = document.getElementById("adminOTPBtn");
  const message = document.getElementById("adminOTPMessage");

  message.textContent = "";
  button.disabled = true;
  button.textContent = "Verifying...";

  try {
    const data = await api("/api/v1/admin/verify-otp", {
      method: "POST",
      body: JSON.stringify({
        challenge_id: adminChallengeId,
        otp
      })
    });

    if (!data.token) {
      throw new Error("Authentication token was not returned.");
    }

   sessionStorage.setItem(TOKEN_KEY, data.token);
adminChallengeId = null;

document.getElementById("adminOTPForm").reset();

if (data.must_change_password === true) {
  showAdminPasswordChange();
} else {
  showAdminDashboard();
  await loadAdminReports();
}
}

  catch (err) {
    message.textContent = err.message;
  } finally {
    button.disabled = false;
    button.textContent = "Verify and Unlock Dashboard";
  }
}


// Return to the email/password form.
function backToAdminLogin() {
  adminChallengeId = null;

  document.getElementById("adminOTPForm").reset();
  document.getElementById("adminLoginMessage").textContent = "";

  showAdminLogin();
}

// REPORT FILTER
function setReportFilter(status) {
  reportFilter = status;
  loadAdminReports();
}

// LOG OUT
function adminLogout() {
  sessionStorage.removeItem(TOKEN_KEY);
  adminChallengeId = null;

  showAdminLogin();
}

// PHONE LIST STATUS
async function loadPhoneListStatus() {
  const info = document.getElementById("phoneListInfo");
  if (!info) return;

  try {
    const data = await api("/api/v1/admin/phone-list");

    const when = data.last_sync
      ? new Date(data.last_sync).toLocaleString()
      : "never";

    info.textContent = data.enabled
      ? `${data.count} numbers, last updated: ${when}`
      : "Turned off (PHONE_LIST_ENABLED=false)";

  } catch (err) {
    info.textContent = err.message;
  }
}

// SYNCHRONIZE PHONE LIST
async function syncPhoneList() {
  const button = document.getElementById("phoneSyncBtn");

  if (button) {
    button.disabled = true;
    button.textContent = "Syncing...";
  }

  try {
    await api("/api/v1/admin/phone-list/sync", {
      method: "POST"
    });
  } catch (err) {
    alert(err.message);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = "Sync now";
    }
  }

  loadPhoneListStatus();
}

// LOAD ADMIN REPORTS
async function loadAdminReports() {
  const container = document.getElementById("reportsContainer");
  if (!container) return;

  if (!sessionStorage.getItem(TOKEN_KEY)) {
    showAdminLogin();
    return;
  }

 showAdminDashboard();
loadPhoneListStatus();
loadAdminManagement();

  for (const filter of ["Pending", "Verified", "Rejected", "All"]) {
    const button = document.getElementById("flt-" + filter);

    if (button) {
      button.style.outline =
        (filter === (reportFilter || "All"))
          ? "2px solid #34d399"
          : "none";
    }
  }

  let reports;
  let stats;

  try {
    [reports, stats] = await Promise.all([
      api(
        "/api/v1/admin/reports" +
        (reportFilter ? "?status=" + encodeURIComponent(reportFilter) : "")
      ),
      api("/api/v1/admin/stats")
    ]);

  } catch (err) {
    container.innerHTML =
      `<p style="color: #f87171; text-align: center; padding: 20px;">
        ${esc(err.message)}
      </p>`;
    return;
  }

  document.getElementById("statTotal").textContent = stats.total;
  document.getElementById("statPending").textContent = stats.pending;
  document.getElementById("statApproved").textContent = stats.verified;

  if (reports.length === 0) {
    container.innerHTML =
      `<p style="color: #94a3b8; text-align: center; padding: 20px;">
        No reports in this view.
      </p>`;
    return;
  }

  container.innerHTML = reports.map((report) => {
    const badge =
      report.status === "Verified"
        ? "#064e3b"
        : report.status === "Rejected"
          ? "#7f1d1d"
          : "#78350f";

    const when = new Date(report.created_at).toLocaleDateString();

    return `
      <div class="bg-slate-950" style="margin-top: 0;">
        <div style="display: flex; justify-content: space-between;
                    flex-wrap: wrap; gap: 8px;">

          <span style="font-size: 0.8rem; color: #34d399;
                       font-weight: 700;">
            ${esc(report.category)}
          </span>

          <span style="font-size: 0.8rem; padding: 2px 10px;
                       border-radius: 999px; background: ${badge};
                       color: #fff;">
            ${esc(report.status)} • ${esc(when)}
          </span>
        </div>

        <h4 style="color: #fff; margin: 6px 0; font-size: 1.05rem;
                   word-break: break-all;">
          ${esc(report.indicator)}
        </h4>

        <p style="color: #94a3b8; font-size: 0.9rem;
                  margin-bottom: 12px;">
          ${esc(report.details)}
        </p>

        <div style="display: flex; gap: 10px;">
          <button
            onclick="updateReportStatus(${Number(report.id)}, 'Verified')"
            style="background: #10b981; color: #020617;
                   padding: 6px 14px; font-size: 0.85rem;">
            ✅ Approve & Add to Scam DB
          </button>

          <button
            onclick="updateReportStatus(${Number(report.id)}, 'Rejected')"
            style="background: #ef4444; color: #fff;
                   padding: 6px 14px; font-size: 0.85rem;">
            ❌ Reject
          </button>
        </div>
      </div>
    `;
  }).join("");
}

// UPDATE REPORT STATUS
async function updateReportStatus(id, newStatus) {
  try {
    await api(`/api/v1/admin/reports/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status: newStatus })
    });

    await loadAdminReports();

  } catch (err) {
    alert(err.message);
  }
}

async function handleAdminPasswordChange(event) {
  event.preventDefault();

  const currentPassword =
    document.getElementById("currentAdminPassword").value;

  const newPassword =
    document.getElementById("newAdminPassword").value;

  const confirmPassword =
    document.getElementById("confirmAdminPassword").value;

  const button = document.getElementById("adminPasswordChangeBtn");
  const message = document.getElementById("adminPasswordChangeMessage");

  message.textContent = "";

  if (newPassword !== confirmPassword) {
    message.textContent = "Your new passwords do not match.";
    return;
  }

  if (newPassword.length < 12) {
    message.textContent = "Your new password must contain at least 12 characters.";
    return;
  }

  button.disabled = true;
  button.textContent = "Changing password...";

  try {
    await api("/api/v1/admin/change-password", {
      method: "POST",
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword
      })
    });

    document.getElementById("adminPasswordChangeForm").reset();

    showAdminDashboard();
    await loadAdminReports();

  } catch (err) {
    message.textContent = err.message;
  } finally {
    button.disabled = false;
    button.textContent = "Change Password";
  }
}

// ==========================================
// 5. ADMINISTRATOR MANAGEMENT (OWNER ONLY)
// ==========================================

// Load administrators. The backend decides whether the
// signed-in account has owner permissions.
async function loadAdminManagement() {
  const section = document.getElementById("adminManagementSection");
  const container = document.getElementById("adminUsersContainer");

  if (!section || !container) return;

  section.classList.add("hidden");

  try {
    const admins = await api("/api/v1/admin/admins");

    // Only show this section if the owner-only API succeeds.
    section.classList.remove("hidden");

    if (!admins.length) {
      container.textContent = "No administrator accounts found.";
      return;
    }

    container.innerHTML = admins.map(admin => {
      const status = admin.is_active ? "Active" : "Inactive";

      const action = admin.role === "owner"
        ? '<span style="color:#34d399;">Owner account</span>'
        : admin.is_active
          ? `<button onclick="deactivateAdmin(${Number(admin.id)})"
               style="background:#dc2626;color:white;padding:6px 12px;">
               Deactivate
             </button>`
          : '<span style="color:#94a3b8;">Deactivated</span>';

      return `
        <div style="padding:14px 0;border-bottom:1px solid #334155;">
          <p style="color:#fff;font-weight:600;">
            ${esc(admin.email)}
          </p>
          <p style="color:#94a3b8;font-size:0.85rem;">
            Role: ${esc(admin.role)} |
            Status: ${status}
          </p>
          <div style="margin-top:8px;">${action}</div>
        </div>
      `;
    }).join("");

  } catch (err) {
    section.classList.add("hidden");
  }
}


// Add a new administrator.
async function handleAddAdmin(event) {
  event.preventDefault();

  const email = document.getElementById("newAdminEmail").value.trim();
  const button = document.getElementById("addAdminBtn");
  const message = document.getElementById("addAdminMessage");

  message.textContent = "";
  button.disabled = true;
  button.textContent = "Adding administrator...";

  try {
    await api("/api/v1/admin/admins", {
      method: "POST",
      body: JSON.stringify({ email })
    });

    document.getElementById("addAdminForm").reset();

    message.style.color = "#34d399";
    message.textContent =
      "Administrator added. A temporary password has been sent to their email.";

    await loadAdminManagement();

  } catch (err) {
    message.style.color = "#f87171";
    message.textContent = err.message;

  } finally {
    button.disabled = false;
    button.textContent = "Add Administrator";
  }
}


// Deactivate an administrator.
async function deactivateAdmin(adminId) {
  if (!confirm("Are you sure you want to deactivate this administrator?")) {
    return;
  }

  try {
    await api(`/api/v1/admin/admins/${adminId}/deactivate`, {
      method: "PATCH"
    });

    await loadAdminManagement();

  } catch (err) {
    alert(err.message);
  }
}
