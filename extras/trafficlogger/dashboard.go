package trafficlogger

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Aetheria Monitor</title>
  <style>
    :root {
      --bg: #070a12;
      --card: #0f172a;
      --card-border: #1e293b;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #38bdf8;
      --accent: #818cf8;
      --rx: #10b981;
      --tx: #f59e0b;
      --danger: #ef4444;
      --online: #22c55e;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: var(--bg); color: var(--text); padding: 20px; min-height: 100vh; }
    .container { max-width: 1200px; margin: 0 auto; }
    
    /* Lock Gate Screen */
    .auth-gate-wrapper {
      min-height: 85vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .auth-gate-brand {
      font-size: 18px;
      font-weight: 800;
      letter-spacing: 3px;
      color: var(--text-muted);
      margin-bottom: 24px;
      display: flex;
      align-items: center;
      gap: 10px;
      text-transform: uppercase;
    }
    .auth-gate-brand span {
      color: var(--primary);
    }
    .auth-gate-card {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 16px;
      padding: 38px 32px;
      width: 100%;
      max-width: 420px;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.6);
      text-align: center;
      position: relative;
      overflow: hidden;
    }
    .auth-gate-card::before {
      content: "";
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 3px;
      background: linear-gradient(90deg, var(--accent), var(--primary));
    }
    .auth-gate-icon {
      width: 56px;
      height: 56px;
      margin: 0 auto 18px;
      border-radius: 12px;
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.25);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 26px;
      color: var(--primary);
    }
    .auth-gate-title {
      font-size: 20px;
      font-weight: 700;
      color: var(--text);
      margin-bottom: 8px;
    }
    .auth-gate-sub {
      font-size: 13px;
      color: var(--text-muted);
      margin-bottom: 24px;
      line-height: 1.5;
    }
    .auth-gate-input {
      width: 100%;
      background: rgba(0, 0, 0, 0.4);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 12px 16px;
      color: var(--text);
      font-size: 15px;
      outline: none;
      margin-bottom: 16px;
      transition: all 0.2s ease;
      text-align: center;
      letter-spacing: 1px;
    }
    .auth-gate-input:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.15);
    }
    .auth-gate-btn {
      width: 100%;
      background: var(--primary);
      color: #000;
      border: none;
      border-radius: 10px;
      padding: 12px;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.2s ease;
    }
    .auth-gate-btn:hover {
      opacity: 0.92;
      transform: translateY(-1px);
    }
    .auth-gate-err {
      display: none;
      margin-top: 14px;
      font-size: 13px;
      color: var(--danger);
      background: rgba(239, 68, 68, 0.1);
      border: 1px solid rgba(239, 68, 68, 0.2);
      padding: 8px 12px;
      border-radius: 8px;
    }

    /* Dashboard UI */
    header { display: flex; justify-content: space-between; align-items: center; padding-bottom: 20px; border-bottom: 1px solid var(--card-border); margin-bottom: 24px; flex-wrap: wrap; gap: 15px; }
    .logo { display: flex; align-items: center; gap: 10px; font-size: 22px; font-weight: 700; color: var(--text); }
    .logo span { color: var(--primary); }
    .header-actions { display: flex; align-items: center; gap: 12px; }
    .badge { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; display: inline-flex; align-items: center; gap: 6px; }
    .badge-live { background: rgba(34, 197, 94, 0.15); color: var(--online); border: 1px solid rgba(34, 197, 94, 0.3); }
    .pulse { width: 8px; height: 8px; border-radius: 50%; background: var(--online); box-shadow: 0 0 8px var(--online); animation: pulse 2s infinite; }
    @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
    
    .btn { background: var(--primary); color: #000; border: none; padding: 6px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 13px; transition: 0.2s; }
    .btn:hover { opacity: 0.9; }
    .btn-secondary { background: rgba(255, 255, 255, 0.06); color: var(--text-muted); border: 1px solid var(--card-border); }
    .btn-secondary:hover { background: rgba(255, 255, 255, 0.12); color: var(--text); }
    .btn-danger { background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.3); padding: 4px 8px; font-size: 12px; }
    .btn-danger:hover { background: var(--danger); color: #fff; }

    .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--card-border); border-radius: 12px; padding: 18px; }
    .card-title { font-size: 13px; color: var(--text-muted); font-weight: 500; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px; }
    .card-val { font-size: 26px; font-weight: 700; }
    .val-primary { color: var(--primary); }
    .val-rx { color: var(--rx); }
    .val-tx { color: var(--tx); }
    .card-sub { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

    .chart-card { margin-bottom: 24px; }
    .chart-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 12px; }
    .chart-title-group { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
    .chart-legend { display: flex; gap: 16px; font-size: 13px; }
    .legend-item { display: flex; align-items: center; gap: 6px; }
    .legend-dot { width: 10px; height: 10px; border-radius: 3px; }
    
    .range-selector { display: inline-flex; background: rgba(0, 0, 0, 0.35); padding: 3px; border-radius: 8px; border: 1px solid var(--card-border); }
    .range-btn { background: transparent; border: none; color: var(--text-muted); padding: 5px 12px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; transition: all 0.2s ease; }
    .range-btn:hover:not(.active) { color: var(--text); }
    .range-btn.active { background: var(--primary); color: #000; box-shadow: 0 1px 4px rgba(56, 189, 248, 0.3); }

    .chart-canvas-container { position: relative; width: 100%; height: 210px; }
    .chart-canvas { width: 100%; height: 100%; display: block; background: rgba(0,0,0,0.25); border-radius: 8px; cursor: crosshair; }
    .chart-tooltip { position: absolute; display: none; pointer-events: none; background: rgba(15, 23, 42, 0.95); border: 1px solid var(--card-border); border-radius: 8px; padding: 8px 12px; font-size: 12px; color: var(--text); box-shadow: 0 4px 16px rgba(0,0,0,0.5); backdrop-filter: blur(8px); z-index: 10; white-space: nowrap; }

    .chart-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--card-border); }
    .summary-item { display: flex; flex-direction: column; gap: 2px; }
    .summary-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); }
    .summary-val { font-size: 15px; font-weight: 700; color: var(--text); }

    .tabs { display: flex; gap: 8px; margin-bottom: 16px; }
    .tab { padding: 8px 16px; border-radius: 8px; background: transparent; color: var(--text-muted); cursor: pointer; border: 1px solid transparent; font-weight: 600; font-size: 14px; }
    .tab.active { background: var(--card); color: var(--text); border-color: var(--card-border); }

    .table-container { overflow-x: auto; background: var(--card); border: 1px solid var(--card-border); border-radius: 12px; }
    table { width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }
    th { padding: 12px 16px; background: rgba(255,255,255,0.02); color: var(--text-muted); font-weight: 600; border-bottom: 1px solid var(--card-border); }
    td { padding: 12px 16px; border-bottom: 1px solid rgba(255,255,255,0.03); vertical-align: middle; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255,255,255,0.02); }
    
    .status-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
    .status-online { background: var(--online); box-shadow: 0 0 6px var(--online); }
    .status-offline { background: var(--text-muted); }

    .empty-state { text-align: center; padding: 40px; color: var(--text-muted); font-size: 14px; }
  </style>
</head>
<body>
  <!-- 1. Strict Auth Gate (Visible when not authenticated) -->
  <div id="authGate" class="auth-gate-wrapper">
    <div class="auth-gate-brand">
      ⚡ <span>AETHERIA</span> PROTOCOL
    </div>
    <div class="auth-gate-card">
      <div class="auth-gate-icon">🔒</div>
      <div class="auth-gate-title">Aetheria Monitor</div>
      <div class="auth-gate-sub">Enter server Secret Key to access traffic monitor and management</div>
      <form onsubmit="handleLogin(event)">
        <input type="password" id="gateSecretInput" class="auth-gate-input" placeholder="Enter Secret Key..." autocomplete="current-password" autofocus />
        <button type="submit" class="auth-gate-btn" id="gateLoginBtn">Sign In</button>
      </form>
      <div id="gateError" class="auth-gate-err">Invalid Secret Key. Access denied.</div>
    </div>
  </div>

  <!-- 2. Main Dashboard (Completely hidden until authenticated) -->
  <div id="dashboardView" class="container" style="display: none;">
    <header>
      <div class="logo">
        ⚡ <span>AETHERIA</span> MONITOR
      </div>
      <div class="header-actions">
        <button class="btn btn-secondary" onclick="lockDashboard()" title="Lock Session">🔒 Lock Session</button>
        <div class="badge badge-live">
          <div class="pulse"></div> LIVE
        </div>
      </div>
    </header>

    <div class="grid-kpi">
      <div class="card">
        <div class="card-title">Online Clients</div>
        <div class="card-val val-primary" id="kpiOnline">0</div>
        <div class="card-sub" id="kpiTotalUsers">0 total registered clients</div>
      </div>
      <div class="card">
        <div class="card-title">Download Speed (RX)</div>
        <div class="card-val val-rx" id="kpiRxSpeed">0 KB/s</div>
        <div class="card-sub" id="kpiTotalRx">Total: 0 MB</div>
      </div>
      <div class="card">
        <div class="card-title">Upload Speed (TX)</div>
        <div class="card-val val-tx" id="kpiTxSpeed">0 KB/s</div>
        <div class="card-sub" id="kpiTotalTx">Total: 0 MB</div>
      </div>
      <div class="card">
        <div class="card-title">Active Connections</div>
        <div class="card-val" id="kpiStreams">0</div>
        <div class="card-sub" id="kpiUpdated">Updated: Just now</div>
      </div>
    </div>

    <div class="card chart-card">
      <div class="chart-header">
        <div class="chart-title-group">
          <div class="card-title" style="margin: 0;">Bandwidth Usage</div>
          <div class="range-selector">
            <button class="range-btn active" id="btnRangeLive" onclick="setChartRange('live')">Live (1 Hour)</button>
            <button class="range-btn" id="btnRange24h" onclick="setChartRange('24h')">24 Hours</button>
          </div>
        </div>
        <div class="chart-legend">
          <div class="legend-item"><div class="legend-dot" style="background: var(--rx);"></div> Download (RX)</div>
          <div class="legend-item"><div class="legend-dot" style="background: var(--tx);"></div> Upload (TX)</div>
        </div>
      </div>
      <div class="chart-canvas-container" id="canvasContainer">
        <canvas id="chartCanvas" class="chart-canvas"></canvas>
        <div id="chartTooltip" class="chart-tooltip"></div>
      </div>
      <div class="chart-summary">
        <div class="summary-item">
          <div class="summary-label">Peak Download (RX)</div>
          <div class="summary-val val-rx" id="summaryPeakRx">0 KB/s</div>
        </div>
        <div class="summary-item">
          <div class="summary-label">Peak Upload (TX)</div>
          <div class="summary-val val-tx" id="summaryPeakTx">0 KB/s</div>
        </div>
        <div class="summary-item">
          <div class="summary-label">Today Transferred</div>
          <div class="summary-val" id="summaryTodayTraffic">0 MB</div>
        </div>
        <div class="summary-item">
          <div class="summary-label">All-Time Total</div>
          <div class="summary-val" id="summaryTotalTraffic">0 MB</div>
        </div>
      </div>
    </div>

    <div class="tabs">
      <button class="tab active" onclick="switchTab('users')">Users & Traffic</button>
      <button class="tab" onclick="switchTab('streams')">Active Streams</button>
    </div>

    <div id="usersView" class="table-container">
      <table>
        <thead>
          <tr>
            <th>User / Key ID</th>
            <th>Status</th>
            <th>Download (RX)</th>
            <th>Upload (TX)</th>
            <th>Total Traffic</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="usersBody">
          <tr><td colspan="6" class="empty-state">Loading users...</td></tr>
        </tbody>
      </table>
    </div>

    <div id="streamsView" class="table-container" style="display: none;">
      <table>
        <thead>
          <tr>
            <th>User</th>
            <th>State</th>
            <th>Destination Address</th>
            <th>TX</th>
            <th>RX</th>
            <th>Duration</th>
          </tr>
        </thead>
        <tbody id="streamsBody">
          <tr><td colspan="6" class="empty-state">No active connections right now</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <script>
    let secret = "";
    let pollInterval = null;

    // Load initial secret from URL param or localStorage
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const authParam = urlParams.get("auth");
      if (authParam) {
        secret = authParam.trim();
        localStorage.setItem("aetheria_secret", secret);
      } else {
        secret = localStorage.getItem("aetheria_secret") || localStorage.getItem("hy2_secret") || "";
      }
    } catch (e) {
      secret = "";
    }

    function getHeaders() {
      const h = {};
      if (secret) h["Authorization"] = secret;
      return h;
    }

    async function handleLogin(e) {
      if (e) e.preventDefault();
      const input = document.getElementById("gateSecretInput");
      const err = document.getElementById("gateError");
      const candidate = input.value.trim();

      err.style.display = "none";
      if (!candidate) {
        err.textContent = "Please enter Secret Key.";
        err.style.display = "block";
        return;
      }

      try {
        const res = await fetch("/traffic", { headers: { "Authorization": candidate } });
        if (res.status === 401) {
          err.textContent = "Invalid Secret Key. Access denied.";
          err.style.display = "block";
          input.focus();
          return;
        }

        // Authentication successful!
        secret = candidate;
        localStorage.setItem("aetheria_secret", secret);
        showDashboard();
      } catch (ex) {
        err.textContent = "Failed to connect to server.";
        err.style.display = "block";
      }
    }

    function showDashboard() {
      document.getElementById("authGate").style.display = "none";
      document.getElementById("dashboardView").style.display = "block";
      initDashboard();
    }

    function lockDashboard() {
      secret = "";
      localStorage.removeItem("aetheria_secret");
      localStorage.removeItem("hy2_secret");
      if (pollInterval) clearInterval(pollInterval);
      document.getElementById("dashboardView").style.display = "none";
      document.getElementById("authGate").style.display = "flex";
      document.getElementById("gateSecretInput").value = "";
      document.getElementById("gateError").style.display = "none";
    }

    async function verifyInitialAuth() {
      if (!secret) {
        document.getElementById("authGate").style.display = "flex";
        document.getElementById("dashboardView").style.display = "none";
        return;
      }
      try {
        const res = await fetch("/traffic", { headers: getHeaders() });
        if (res.ok) {
          showDashboard();
        } else {
          lockDashboard();
        }
      } catch (e) {
        lockDashboard();
      }
    }

    function formatBytes(bytes) {
      if (!bytes || bytes === 0) return "0 B";
      const k = 1024;
      const sizes = ["B", "KB", "MB", "GB", "TB"];
      const i = Math.floor(Math.log(bytes) / Math.log(k));
      if (i < 0) return "0 B";
      return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
    }

    function formatSpeed(bytesPerSec) {
      const bits = bytesPerSec * 8;
      if (bits >= 1000000000) {
        return (bits / 1000000000).toFixed(2) + " Gbps";
      }
      if (bits >= 1000000) {
        return (bits / 1000000).toFixed(2) + " Mbps";
      }
      return (bytesPerSec / 1024).toFixed(1) + " KB/s";
    }

    let activeTab = "users";
    function switchTab(t) {
      activeTab = t;
      document.querySelectorAll(".tab").forEach((b, i) => {
        b.classList.toggle("active", (i === 0 && t === "users") || (i === 1 && t === "streams"));
      });
      document.getElementById("usersView").style.display = t === "users" ? "block" : "none";
      document.getElementById("streamsView").style.display = t === "streams" ? "block" : "none";
    }

    let activeRange = "live";
    let historyPoints = [];
    let hoverIdx = -1;
    let lastTx = 0, lastRx = 0, lastTime = Date.now();

    function setChartRange(r) {
      activeRange = r;
      document.getElementById("btnRangeLive").classList.toggle("active", r === "live");
      document.getElementById("btnRange24h").classList.toggle("active", r === "24h");
      fetchHistory();
    }

    async function fetchHistory() {
      try {
        const res = await fetch("/traffic/history?range=" + activeRange, { headers: getHeaders() }).catch(() => null);
        if (res && res.ok) {
          const data = await res.json();
          historyPoints = data.points || [];

          document.getElementById("summaryPeakRx").textContent = formatSpeed(data.peak_rx_speed || 0);
          document.getElementById("summaryPeakTx").textContent = formatSpeed(data.peak_tx_speed || 0);
          const todayTotal = (data.today_rx || 0) + (data.today_tx || 0);
          document.getElementById("summaryTodayTraffic").textContent = formatBytes(todayTotal);
          const allTotal = (data.total_rx || 0) + (data.total_tx || 0);
          document.getElementById("summaryTotalTraffic").textContent = formatBytes(allTotal);

          drawChart();
        } else if (res && res.status === 401) {
          lockDashboard();
        }
      } catch (e) {
        console.error("History fetch error:", e);
      }
    }

    async function fetchData() {
      try {
        const [trafficRes, onlineRes, streamsRes] = await Promise.all([
          fetch("/traffic", { headers: getHeaders() }).catch(() => null),
          fetch("/online", { headers: getHeaders() }).catch(() => null),
          fetch("/dump/streams", { credentials: "same-origin", headers: { ...getHeaders(), "Accept": "application/json" } }).catch(() => null)
        ]);

        if (trafficRes && trafficRes.status === 401) {
          lockDashboard();
          return;
        }

        let trafficData = trafficRes && trafficRes.ok ? await trafficRes.json() : {};
        let onlineData = onlineRes && onlineRes.ok ? await onlineRes.json() : {};
        let streamsData = streamsRes && streamsRes.ok ? await streamsRes.json() : { streams: [] };

        renderKPI(trafficData, onlineData, streamsData);
        renderUsers(trafficData, onlineData);
        renderStreams(streamsData.streams || []);
      } catch (e) {
        console.error("Fetch error:", e);
      }
    }

    function renderKPI(traffic, online, streams) {
      let totalRx = 0, totalTx = 0;
      const userIds = Object.keys(traffic || {});
      userIds.forEach(id => {
        totalRx += traffic[id].rx || 0;
        totalTx += traffic[id].tx || 0;
      });

      const onlineCount = Object.keys(online || {}).length;
      document.getElementById("kpiOnline").textContent = onlineCount;
      document.getElementById("kpiTotalUsers").textContent = userIds.length + " registered clients";

      document.getElementById("kpiTotalRx").textContent = "Total: " + formatBytes(totalRx);
      document.getElementById("kpiTotalTx").textContent = "Total: " + formatBytes(totalTx);

      const now = Date.now();
      const dt = Math.max((now - lastTime) / 1000, 1);
      
      let rxSpeed = 0, txSpeed = 0;
      if (lastRx > 0 && totalRx >= lastRx) {
        rxSpeed = (totalRx - lastRx) / dt;
      }
      if (lastTx > 0 && totalTx >= lastTx) {
        txSpeed = (totalTx - lastTx) / dt;
      }
      lastRx = totalRx;
      lastTx = totalTx;
      lastTime = now;

      document.getElementById("kpiRxSpeed").textContent = formatSpeed(rxSpeed);
      document.getElementById("kpiTxSpeed").textContent = formatSpeed(txSpeed);

      document.getElementById("kpiStreams").textContent = (streams.streams || []).length;
      document.getElementById("kpiUpdated").textContent = "Updated: " + new Date().toLocaleTimeString();

      if (activeRange === "live") {
        const curSec = Math.floor(now / 1000);
        const lastPt = historyPoints[historyPoints.length - 1];
        if (!lastPt || curSec - lastPt.t >= 4) {
          historyPoints.push({
            t: curSec,
            rx_speed: rxSpeed,
            tx_speed: txSpeed,
            rx_bytes: rxSpeed * 2,
            tx_bytes: txSpeed * 2
          });
          if (historyPoints.length > 720) historyPoints.shift();
        } else {
          lastPt.rx_speed = rxSpeed;
          lastPt.tx_speed = txSpeed;
        }
        drawChart();
      }
    }

    function renderUsers(traffic, online) {
      const tbody = document.getElementById("usersBody");
      const users = Object.keys(traffic || {});
      if (users.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No clients registered yet</td></tr>';
        return;
      }

      users.sort((a, b) => {
        const totalA = (traffic[a].rx || 0) + (traffic[a].tx || 0);
        const totalB = (traffic[b].rx || 0) + (traffic[b].tx || 0);
        return totalB - totalA;
      });

      let html = "";
      users.forEach(id => {
        const isOnline = online && online[id] && online[id] > 0;
        const onlineCount = isOnline ? online[id] : 0;
        const rx = traffic[id].rx || 0;
        const tx = traffic[id].tx || 0;
        const total = rx + tx;

        html += "<tr>" +
          "<td><strong>" + escapeHtml(id) + "</strong></td>" +
          "<td>" +
            '<span class="status-dot ' + (isOnline ? 'status-online' : 'status-offline') + '"></span>' +
            (isOnline ? "Online (" + onlineCount + ")" : "Offline") +
          "</td>" +
          '<td style="color:var(--rx)">' + formatBytes(rx) + "</td>" +
          '<td style="color:var(--tx)">' + formatBytes(tx) + "</td>" +
          "<td><strong>" + formatBytes(total) + "</strong></td>" +
          "<td>" +
            '<button class="btn btn-danger js-kick-btn" data-user-id="' + escapeHtml(id) + '">Kick</button>' +
          "</td>" +
        "</tr>";
      });
      tbody.innerHTML = html;
      tbody.querySelectorAll(".js-kick-btn").forEach(btn => {
        btn.addEventListener("click", () => {
          const userId = btn.getAttribute("data-user-id");
          if (userId !== null) kickUser(userId);
        });
      });
    }

    function renderStreams(streams) {
      const tbody = document.getElementById("streamsBody");
      if (!streams || streams.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No active connections right now</td></tr>';
        return;
      }

      let html = "";
      streams.forEach(s => {
        const authName = s.auth || s.auth_id || "Anonymous";
        const txBytes = s.tx ?? s.tx_bytes ?? 0;
        const rxBytes = s.rx ?? s.rx_bytes ?? 0;
        let durSec = s.duration;
        if (durSec == null && s.initial_at) {
          const startedMs = Date.parse(s.initial_at);
          if (!Number.isNaN(startedMs)) {
            durSec = Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
          }
        }
        html += "<tr>" +
          "<td><strong>" + escapeHtml(authName) + "</strong></td>" +
          '<td><span class="badge" style="background:rgba(56,189,248,0.1);color:var(--primary)">' + escapeHtml(s.state || "ACTIVE") + "</span></td>" +
          "<td><code>" + escapeHtml(s.req_addr || "-") + "</code></td>" +
          '<td style="color:var(--tx)">' + formatBytes(txBytes) + "</td>" +
          '<td style="color:var(--rx)">' + formatBytes(rxBytes) + "</td>" +
          "<td>" + formatDuration(durSec || 0) + "</td>" +
        "</tr>";
      });
      tbody.innerHTML = html;
    }

    async function kickUser(id) {
      if (!confirm("Are you sure you want to disconnect user '" + id + "'?")) return;
      try {
        const res = await fetch("/kick", {
          method: "POST",
          headers: { ...getHeaders(), "Content-Type": "application/json" },
          body: JSON.stringify([id])
        });
        if (res.ok) {
          fetchData();
        } else {
          alert("Kick failed: " + res.statusText);
        }
      } catch (e) {
        alert("Kick error: " + e.message);
      }
    }

    function formatDuration(sec) {
      if (sec < 60) return sec + "s";
      const m = Math.floor(sec / 60);
      const s = sec % 60;
      if (m < 60) return m + "m " + s + "s";
      const h = Math.floor(m / 60);
      return h + "h " + (m % 60) + "m";
    }

    function escapeHtml(str) {
      if (!str) return "";
      return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    }

    function drawChart() {
      const canvas = document.getElementById("chartCanvas");
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      const dpr = window.devicePixelRatio || 1;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (w === 0 || h === 0) return;

      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }
      ctx.resetTransform();
      ctx.scale(dpr, dpr);

      ctx.clearRect(0, 0, w, h);

      if (!historyPoints || historyPoints.length < 2) {
        ctx.fillStyle = "#64748b";
        ctx.font = "12px sans-serif";
        ctx.textAlign = "center";
        ctx.fillText("Waiting for traffic activity...", w / 2, h / 2);
        return;
      }

      let maxSpeed = 1024 * 10;
      for (const pt of historyPoints) {
        if (pt.rx_speed > maxSpeed) maxSpeed = pt.rx_speed;
        if (pt.tx_speed > maxSpeed) maxSpeed = pt.tx_speed;
      }
      maxSpeed = maxSpeed * 1.15;

      const padTop = 15, padBottom = 25, padLeft = 10, padRight = 10;
      const chartW = w - padLeft - padRight;
      const chartH = h - padTop - padBottom;

      ctx.strokeStyle = "rgba(255,255,255,0.06)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let i = 0; i <= 3; i++) {
        const y = padTop + (chartH / 3) * i;
        ctx.moveTo(padLeft, y);
        ctx.lineTo(w - padRight, y);
      }
      ctx.stroke();

      ctx.fillStyle = "rgba(148, 163, 184, 0.7)";
      ctx.font = "10px sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(formatSpeed(maxSpeed), padLeft + 4, padTop + 10);
      ctx.fillText(formatSpeed(maxSpeed / 2), padLeft + 4, padTop + chartH / 2);

      const n = historyPoints.length;
      const getX = (i) => padLeft + (i / (n - 1)) * chartW;
      const getY = (val) => padTop + chartH - (val / maxSpeed) * chartH;

      function renderArea(key, color, gradStart, gradEnd) {
        ctx.beginPath();
        ctx.moveTo(getX(0), getY(historyPoints[0][key] || 0));
        for (let i = 1; i < n; i++) {
          ctx.lineTo(getX(i), getY(historyPoints[i][key] || 0));
        }
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.stroke();

        ctx.lineTo(getX(n - 1), padTop + chartH);
        ctx.lineTo(getX(0), padTop + chartH);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, padTop, 0, padTop + chartH);
        grad.addColorStop(0, gradStart);
        grad.addColorStop(1, gradEnd);
        ctx.fillStyle = grad;
        ctx.fill();
      }

      renderArea("rx_speed", "#10b981", "rgba(16, 185, 129, 0.28)", "rgba(16, 185, 129, 0.0)");
      renderArea("tx_speed", "#f59e0b", "rgba(245, 158, 11, 0.28)", "rgba(245, 158, 11, 0.0)");

      if (hoverIdx >= 0 && hoverIdx < n) {
        const hX = getX(hoverIdx);
        ctx.strokeStyle = "rgba(255,255,255,0.4)";
        ctx.lineWidth = 1;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(hX, padTop);
        ctx.lineTo(hX, padTop + chartH);
        ctx.stroke();
        ctx.setLineDash([]);

        const pt = historyPoints[hoverIdx];
        const ry = getY(pt.rx_speed || 0);
        const ty = getY(pt.tx_speed || 0);

        ctx.fillStyle = "#10b981";
        ctx.beginPath();
        ctx.arc(hX, ry, 4, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = "#f59e0b";
        ctx.beginPath();
        ctx.arc(hX, ty, 4, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.fillStyle = "rgba(148, 163, 184, 0.6)";
      ctx.font = "10px sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(new Date(historyPoints[0].t * 1000).toLocaleTimeString(), padLeft, h - 6);
      ctx.textAlign = "right";
      ctx.fillText(new Date(historyPoints[n - 1].t * 1000).toLocaleTimeString(), w - padRight, h - 6);
    }

    const canvas = document.getElementById("chartCanvas");
    const tooltip = document.getElementById("chartTooltip");
    if (canvas) {
      canvas.addEventListener("mousemove", (e) => {
        if (!historyPoints || historyPoints.length < 2) return;
        const rect = canvas.getBoundingClientRect();
        const mouseX = e.clientX - rect.left;
        const padLeft = 10, padRight = 10;
        const chartW = canvas.clientWidth - padLeft - padRight;
        const ratio = Math.max(0, Math.min(1, (mouseX - padLeft) / chartW));
        hoverIdx = Math.round(ratio * (historyPoints.length - 1));

        const pt = historyPoints[hoverIdx];
        if (pt) {
          const timeStr = new Date(pt.t * 1000).toLocaleTimeString();
          tooltip.innerHTML = '<strong>' + timeStr + '</strong><br>' +
            '<span style="color:var(--rx)">RX: ' + formatSpeed(pt.rx_speed || 0) + '</span><br>' +
            '<span style="color:var(--tx)">TX: ' + formatSpeed(pt.tx_speed || 0) + '</span>';
          tooltip.style.display = "block";
          let tipX = mouseX + 15;
          if (tipX + 120 > canvas.clientWidth) tipX = mouseX - 130;
          tooltip.style.left = tipX + "px";
          tooltip.style.top = "20px";
        }
        drawChart();
      });

      canvas.addEventListener("mouseleave", () => {
        hoverIdx = -1;
        if (tooltip) tooltip.style.display = "none";
        drawChart();
      });
    }

    function initDashboard() {
      fetchHistory();
      fetchData();
      if (pollInterval) clearInterval(pollInterval);
      pollInterval = setInterval(fetchData, 2000);
    }

    window.addEventListener("resize", drawChart);
    window.addEventListener("DOMContentLoaded", verifyInitialAuth);
  </script>
</body>
</html>
`
