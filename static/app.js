(() => {
  const state = {
    source: "sample",
    apps: new Set(),
    ips: [],
    domains: [],
    ports: [],
    lastResult: null,
    selectedPacketNum: null,
  };

  const el = (id) => document.getElementById(id);

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function loadStatus() {
    const badge = el("engineStatusBadge");
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      if (data.dpi_engine_ready) {
        badge.textContent = "DPI Engine Ready";
        badge.className = "status-pill status-ok";
      } else {
        badge.textContent = "Binary Missing (Build C++)";
        badge.className = "status-pill status-err";
      }
      el("sampleSize").textContent = data.sample_pcap_ready
        ? formatBytes(data.sample_pcap_size)
        : "Not generated";
    } catch {
      badge.textContent = "Server Offline";
      badge.className = "status-pill status-err";
    }
  }

  function renderTags(list, containerId, onRemove) {
    const container = el(containerId);
    container.innerHTML = "";
    list.forEach((val, idx) => {
      const tag = document.createElement("span");
      tag.className = "tag-item mono";
      tag.innerHTML = `${escapeHtml(val)} <button type="button" aria-label="Remove">&times;</button>`;
      tag.querySelector("button").addEventListener("click", () => {
        list.splice(idx, 1);
        onRemove();
      });
      container.appendChild(tag);
    });
  }

  function addUnique(list, value) {
    const clean = String(value).trim();
    if (!clean || list.includes(clean)) return;
    list.push(clean);
    syncAllTags();
  }

  function syncAllTags() {
    renderTags(state.ips, "ipTags", syncAllTags);
    renderTags(state.domains, "domainTags", syncAllTags);
    renderTags(state.ports, "portTags", syncAllTags);
  }

  // Source switch
  document.querySelectorAll(".toggle-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".toggle-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.source = btn.dataset.source;
      el("samplePanel").classList.toggle("hidden", state.source !== "sample");
      el("uploadPanel").classList.toggle("hidden", state.source !== "upload");
    });
  });

  // Upload file selection & drag-drop
  const fileInput = el("pcapFileInput");
  const dropzone = el("dropzone");
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) {
      el("uploadFileName").textContent = `${fileInput.files[0].name} (${formatBytes(fileInput.files[0].size)})`;
    }
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length > 0) {
      fileInput.files = e.dataTransfer.files;
      el("uploadFileName").textContent = `${fileInput.files[0].name} (${formatBytes(fileInput.files[0].size)})`;
    }
  });

  // Regenerate sample PCAP
  el("regenSampleBtn").addEventListener("click", async () => {
    const btn = el("regenSampleBtn");
    btn.disabled = true;
    btn.textContent = "Generating...";
    try {
      const res = await fetch("/api/generate-test-pcap", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to generate sample");
      el("sampleSize").textContent = formatBytes(data.size);
    } catch (err) {
      showError(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Regenerate Sample PCAP";
    }
  });

  // App chips
  el("appChips").addEventListener("click", (e) => {
    const btn = e.target.closest(".chip-toggle");
    if (!btn) return;
    const appName = btn.dataset.app;
    if (state.apps.has(appName)) {
      state.apps.delete(appName);
      btn.classList.remove("selected");
    } else {
      state.apps.add(appName);
      btn.classList.add("selected");
    }
  });

  // Tag inputs + presets
  function isValidIPv4(ip) {
    const parts = ip.split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }

  function bindTagInput(inputId, btnId, list, validator, invalidMsg) {
    const submit = () => {
      const input = el(inputId);
      const val = input.value.trim();
      if (!val) return;
      if (validator && !validator(val)) {
        showError(invalidMsg(val));
        return;
      }
      showError("");
      if (!list.includes(val)) {
        list.push(val);
        syncAllTags();
      }
      input.value = "";
    };
    el(btnId).addEventListener("click", submit);
    el(inputId).addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submit();
      }
    });
  }

  bindTagInput(
    "ipInput",
    "addIpBtn",
    state.ips,
    isValidIPv4,
    (v) => `Invalid IPv4 address: "${v}". Use dotted-quad format like 192.168.1.50.`
  );
  bindTagInput("domainInput", "addDomainBtn", state.domains);
  bindTagInput(
    "portInput",
    "addPortBtn",
    state.ports,
    (v) => /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535,
    (v) => `Invalid port: "${v}". Enter a number between 1 and 65535.`
  );

  el("presetIpBtn").addEventListener("click", () => {
    addUnique(state.ips, "192.168.1.50");
  });
  el("presetDomainBtn").addEventListener("click", () => {
    addUnique(state.domains, "*.facebook.com");
  });
  el("presetPortBtn").addEventListener("click", () => {
    addUnique(state.ports, "80");
  });

  el("clearRulesBtn").addEventListener("click", () => {
    state.apps.clear();
    state.ips = [];
    state.domains = [];
    state.ports = [];
    document.querySelectorAll(".chip-toggle").forEach((c) => c.classList.remove("selected"));
    syncAllTags();
  });

  // Thread summary
  function updateThreadSummary() {
    const lbs = parseInt(el("lbsInput").value, 10) || 1;
    const fps = parseInt(el("fpsInput").value, 10) || 1;
    el("threadSummary").innerHTML = `Total worker pipeline: ${lbs} LB${lbs > 1 ? "s" : ""} &rarr; ${lbs * fps} Fast Paths`;
  }
  el("lbsInput").addEventListener("input", updateThreadSummary);
  el("fpsInput").addEventListener("input", updateThreadSummary);

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      el(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  function showError(msg) {
    const banner = el("errorBanner");
    if (!msg) {
      banner.classList.add("hidden");
      banner.textContent = "";
    } else {
      banner.textContent = msg;
      banner.classList.remove("hidden");
    }
  }

  // Run analysis
  el("runBtn").addEventListener("click", async () => {
    showError("");
    const runBtn = el("runBtn");
    const form = new FormData();
    form.append("pcap_source", state.source);
    if (state.source === "upload") {
      if (!fileInput.files.length) {
        showError("Please select a .pcap file to upload.");
        return;
      }
      form.append("pcap_file", fileInput.files[0]);
    }
    form.append("block_apps", JSON.stringify(Array.from(state.apps)));
    form.append("block_ips", JSON.stringify(state.ips));
    form.append("block_domains", JSON.stringify(state.domains));
    form.append("block_ports", JSON.stringify(state.ports));
    form.append("lbs", el("lbsInput").value);
    form.append("fps", el("fpsInput").value);

    runBtn.disabled = true;
    runBtn.textContent = "Inspecting Packets...";

    try {
      const res = await fetch("/api/analyze", { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Analysis failed");
      }
      state.lastResult = data;
      renderResults(data);
    } catch (err) {
      showError(err.message);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Run Deep Packet Inspection";
    }
  });

  function renderResults(data) {
    el("emptyState").classList.add("hidden");
    el("resultsContainer").classList.remove("hidden");

    const dlBtn = el("downloadBtn");
    dlBtn.href = data.download_url;
    dlBtn.classList.remove("hidden");

    const { stats, threads, applications, domains, flows } = data.report;

    // KPIs
    el("kpiTotal").textContent = stats.total_packets;
    el("kpiTransport").textContent = `${stats.tcp_packets} TCP / ${stats.udp_packets} UDP`;
    el("kpiForwarded").textContent = stats.forwarded_packets;
    el("kpiBytes").textContent = `${formatBytes(stats.total_bytes)} processed`;
    el("kpiDropped").textContent = stats.dropped_packets;
    el("kpiDropRate").textContent = `${stats.drop_rate.toFixed(2)}% drop rate`;
    el("kpiFlows").textContent = flows.length;
    el("kpiDomainsCount").textContent = `${domains.length} domains detected`;

    // App bar chart
    const barsEl = el("appBarsContainer");
    barsEl.innerHTML = "";
    const maxPkts = Math.max(1, ...applications.map((a) => a.packets));
    applications.forEach((a) => {
      const pct = Math.round((a.packets / maxPkts) * 100);
      const isBlocked = a.blocked_connections > 0;
      const row = document.createElement("div");
      row.className = "bar-row";
      row.innerHTML = `
        <span class="mono">${escapeHtml(a.app)}</span>
        <div class="bar-track"><div class="bar-fill ${isBlocked ? "blocked" : ""}" style="width:${pct}%"></div></div>
        <span class="muted">${a.packets} pkts</span>
      `;
      barsEl.appendChild(row);
    });

    // Donut chart
    renderDonut(stats.forwarded_packets, stats.dropped_packets);

    // Thread stats
    const tBars = el("threadBars");
    tBars.innerHTML = "";
    (threads.load_balancers || []).forEach((lb) => {
      tBars.innerHTML += `<div class="thread-row"><span>LB${lb.id} dispatched</span><strong>${lb.dispatched} pkts</strong></div>`;
    });
    (threads.fast_paths || []).forEach((fp) => {
      tBars.innerHTML += `<div class="thread-row"><span>FP${fp.id} processed (${fp.sni_extractions} SNIs)</span><strong>${fp.processed} pkts / ${fp.dropped} dropped</strong></div>`;
    });

    // Domains table
    const domBody = el("domainsTableBody");
    domBody.innerHTML = "";
    if (!domains.length) {
      domBody.innerHTML = `<tr><td colspan="5" class="muted">No TLS SNI, HTTP Host, or DNS domains detected.</td></tr>`;
    } else {
      domains.forEach((d) => {
        domBody.innerHTML += `
          <tr>
            <td class="mono">${escapeHtml(d.domain)}</td>
            <td><span class="badge badge-app">${escapeHtml(d.app)}</span></td>
            <td>${d.connections}</td>
            <td>${d.packets}</td>
            <td><span class="badge ${d.blocked ? "badge-block" : "badge-allow"}">${d.blocked ? "BLOCKED" : "ALLOWED"}</span></td>
          </tr>`;
      });
    }

    // Flows & Packets
    renderFlows();
    renderPackets();

    // Console
    el("consoleCommand").textContent = data.command || "";
    el("consoleStdout").textContent = data.stdout || "";
  }

  function renderDonut(forwarded, dropped) {
    const svg = el("donutChart");
    const total = Math.max(1, forwarded + dropped);
    const r = 50;
    const c = 2 * Math.PI * r;
    const fwdLen = (forwarded / total) * c;
    const dropLen = (dropped / total) * c;

    svg.innerHTML = `
      <circle cx="68" cy="68" r="${r}" fill="none" stroke="#182235" stroke-width="18"></circle>
      <circle cx="68" cy="68" r="${r}" fill="none" stroke="#22c55e" stroke-width="18"
        stroke-dasharray="${fwdLen} ${c}" transform="rotate(-90 68 68)"></circle>
      <circle cx="68" cy="68" r="${r}" fill="none" stroke="#ef4444" stroke-width="18"
        stroke-dasharray="${dropLen} ${c}" stroke-dashoffset="${-fwdLen}" transform="rotate(-90 68 68)"></circle>
      <text x="68" y="65" text-anchor="middle" fill="#e6edf7" font-size="16" font-weight="700">${forwarded + dropped}</text>
      <text x="68" y="82" text-anchor="middle" fill="#8ea0bd" font-size="10">PACKETS</text>
    `;

    el("donutLegend").innerHTML = `
      <div class="legend-item"><span class="legend-dot" style="background:#22c55e"></span> Forwarded: <strong>${forwarded}</strong></div>
      <div class="legend-item"><span class="legend-dot" style="background:#ef4444"></span> Dropped: <strong>${dropped}</strong></div>
    `;
  }

  function renderFlows() {
    if (!state.lastResult) return;
    const query = el("flowSearchInput").value.trim().toLowerCase();
    const statusFilter = el("flowStatusFilter").value;
    const flows = state.lastResult.report.flows || [];

    const filtered = flows.filter((f) => {
      if (statusFilter === "blocked" && !f.blocked) return false;
      if (statusFilter === "forwarded" && f.blocked) return false;
      if (!query) return true;
      const hay = `${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${f.protocol} ${f.app} ${f.sni}`.toLowerCase();
      return hay.includes(query);
    });

    el("flowCountLabel").textContent = `Showing ${filtered.length} of ${flows.length} flows`;
    const body = el("flowsTableBody");
    body.innerHTML = "";
    filtered.forEach((f) => {
      body.innerHTML += `
        <tr>
          <td class="mono">${escapeHtml(f.src_ip)}:${f.src_port}</td>
          <td class="mono">${escapeHtml(f.dst_ip)}:${f.dst_port}</td>
          <td>${escapeHtml(f.protocol)}</td>
          <td><span class="badge badge-app">${escapeHtml(f.app)}</span></td>
          <td class="mono">${escapeHtml(f.sni || "—")}</td>
          <td>${f.packets}</td>
          <td>${formatBytes(f.bytes)}</td>
          <td><span class="badge ${f.blocked ? "badge-block" : "badge-allow"}">${f.blocked ? "BLOCKED" : "FORWARDED"}</span></td>
        </tr>`;
    });
  }

  function renderPackets() {
    if (!state.lastResult) return;
    const query = el("packetSearchInput").value.trim().toLowerCase();
    const packets = state.lastResult.packets || [];
    const filtered = packets.filter((p) => {
      if (!query) return true;
      const hay = `${p.num} ${p.src_ip} ${p.dst_ip} ${p.protocol} ${p.flags} ${p.payload_preview}`.toLowerCase();
      return hay.includes(query);
    });

    el("packetCountLabel").textContent = `Showing ${filtered.length} decoded packets`;
    const body = el("packetsTableBody");
    body.innerHTML = "";
    const drawer = el("packetDetailDrawer");
    drawer.classList.add("hidden");

    filtered.forEach((p) => {
      const src = p.src_port != null ? `${p.src_ip}:${p.src_port}` : p.src_ip;
      const dst = p.dst_port != null ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;
      const tr = document.createElement("tr");
      tr.className = "clickable";
      tr.innerHTML = `
        <td>${p.num}</td>
        <td class="mono">${escapeHtml(p.time)}</td>
        <td class="mono">${escapeHtml(src)}</td>
        <td class="mono">${escapeHtml(dst)}</td>
        <td>${escapeHtml(p.protocol || p.ether_type)}</td>
        <td class="mono">${escapeHtml(p.flags || "—")}</td>
        <td>${p.payload_length} B</td>
      `;
      tr.addEventListener("click", () => {
        drawer.classList.remove("hidden");
        drawer.innerHTML = `
          <div class="packet-drawer-grid">
            <div><span class="muted">Packet:</span> #${p.num}</div>
            <div><span class="muted">Src MAC:</span> <span class="mono">${escapeHtml(p.src_mac)}</span></div>
            <div><span class="muted">Dst MAC:</span> <span class="mono">${escapeHtml(p.dst_mac)}</span></div>
            <div><span class="muted">EtherType:</span> <span class="mono">${escapeHtml(p.ether_type)}</span></div>
            <div><span class="muted">TTL:</span> ${escapeHtml(p.ttl || "—")}</div>
            <div><span class="muted">Payload:</span> ${p.payload_length} bytes</div>
          </div>
          <div><span class="muted">Hex Preview:</span> <span class="mono">${escapeHtml(p.payload_preview || "(no payload)")}</span></div>
        `;
      });
      body.appendChild(tr);
    });
  }

  el("flowSearchInput").addEventListener("input", renderFlows);
  el("flowStatusFilter").addEventListener("change", renderFlows);
  el("packetSearchInput").addEventListener("input", renderPackets);

  loadStatus();
})();
