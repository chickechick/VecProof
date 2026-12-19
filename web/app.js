const state = {
  datasets: [],
  orders: [],
  selectedDatasetId: null,
  selectedIndices: new Set([0]),
};

function $(id) {
  return document.getElementById(id);
}

function shortAddr(addr) {
  return addr ? `${addr.slice(0, 10)}…${addr.slice(-6)}` : "—";
}

function fmtNum(n) {
  return Number(n).toLocaleString("en-US");
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function fetchState() {
  const res = await fetch("/api/state");
  const data = await res.json();

  $("verifier-addr").textContent = data.contracts.verifier;
  $("market-addr").textContent = data.contracts.market;
  $("seller-bal").textContent = `${Number(data.accounts.seller.balanceEth).toFixed(4)} ETH`;
  $("buyer-bal").textContent = `${Number(data.accounts.buyer.balanceEth).toFixed(4)} ETH`;

  state.datasets = data.datasets;
  state.orders = data.orders;

  if (!state.selectedDatasetId && data.datasets.length > 0) {
    state.selectedDatasetId = data.datasets[data.datasets.length - 1].datasetId;
    state.selectedIndices = new Set([0]);
  }

  renderDatasetSelect();
  renderActiveDataset();
  renderOrdersTable();
}

function renderDatasetSelect() {
  const sel = $("active-dataset");
  sel.innerHTML = state.datasets
    .map(
      (d) =>
        `<option value="${d.datasetId}" ${d.datasetId === state.selectedDatasetId ? "selected" : ""}>` +
        `#${d.datasetId} ${escapeHtml(d.label)} [${d.mode} · ${d.chunkCount}块 · ${d.priceEth} ETH]` +
        `</option>`
    )
    .join("");
}

function renderActiveDataset() {
  const ds = state.datasets.find((d) => d.datasetId === state.selectedDatasetId);
  if (!ds) return;

  $("dataset-meta").innerHTML = `
    <div><strong>链下存储 URI：</strong><span class="mono">${escapeHtml(ds.offchainUri)}</span></div>
    <div><strong>向量承诺 C (32B压缩)：</strong><span class="mono">${escapeHtml(ds.commitmentCompressed)}</span></div>
    <div><strong>分块 / 域规模：</strong>${ds.chunkCount} chunks / N=${ds.domainSize}（承诺耗时 ${ds.commitTimeMs} ms，发布 Gas ${fmtNum(ds.publishGasUsed)}）</div>
    <div><strong>隐私模式：</strong>${escapeHtml(ds.mode)}</div>
  `;

  const isPrivate = ds.mode === "PrivatePedersenZK";
  if (isPrivate && state.selectedIndices.size > 1) {
    state.selectedIndices = new Set([[...state.selectedIndices][0]]);
  }

  const grid = $("chunk-grid");
  grid.innerHTML = ds.chunks
    .map((c) => {
      const checked = state.selectedIndices.has(c.index);
      return `
        <label class="chunk-item ${checked ? "selected" : ""}" title="${escapeHtml(c.preview)}">
          <input type="${isPrivate ? "radio" : "checkbox"}" name="chunk-pick" data-idx="${c.index}" ${checked ? "checked" : ""}>
          <span class="mono">#${c.index} (${c.byteLength}B)</span>
        </label>
      `;
    })
    .join("");

  grid.querySelectorAll("input[data-idx]").forEach((el) => {
    el.addEventListener("change", (ev) => {
      const idx = Number(ev.target.dataset.idx);
      if (isPrivate) {
        state.selectedIndices = new Set([idx]);
      } else if (ev.target.checked) {
        state.selectedIndices.add(idx);
      } else {
        state.selectedIndices.delete(idx);
      }
      $("selected-count").textContent = `已选 ${state.selectedIndices.size} 块`;
      ev.target.closest(".chunk-item")?.classList.toggle("selected", ev.target.checked);
      if (isPrivate) renderActiveDataset();
    });
  });

  $("selected-count").textContent = `已选 ${state.selectedIndices.size} 块`;
}

function renderOrdersTable() {
  const tbody = $("orders-tbody");
  if (state.orders.length === 0) {
    tbody.innerHTML = `<tr><th colspan="7" class="muted">暂无订单，点击上方“托管下单 + 生成证明并上链结算”体验。</th></tr>`;
    return;
  }
  tbody.innerHTML = [...state.orders]
    .reverse()
    .map((o) => {
      const s = o.settlement;
      const statusHtml =
        o.status === "Settled"
          ? `<span class="pill-ok">Settled ✓</span>`
          : `<span class="pill-warn">${escapeHtml(o.status)}</span>`;
      return `
        <tr>
          <th>#${o.orderId}</th>
          <td>#${o.datasetId}</td>
          <td class="mono">[${o.queryIndices.join(",")}]</td>
          <td>${s ? escapeHtml(s.kind) : "—"}</td>
          <td>${statusHtml}</td>
          <td>${s ? `${s.proofCompressedBytes}B / ${s.proofUncompressedBytes}B` : "—"}</td>
          <td class="mono">${s ? fmtNum(s.gasUsed) : "—"}</td>
        </tr>
      `;
    })
    .join("");
}

function renderBarChart(containerId, items, unit = "") {
  const maxVal = Math.max(...items.map((x) => x.value), 1);
  const barH = 26;
  const gap = 12;
  const labelW = 132;
  const chartW = 230;
  const totalH = items.length * (barH + gap) + 12;

  const rows = items
    .map((item, i) => {
      const y = i * (barH + gap) + 8;
      const w = Math.max(4, Math.round((item.value / maxVal) * chartW));
      return `
        <text x="0" y="${y + 17}" fill="currentColor" font-size="11">${escapeHtml(item.label)}</text>
        <rect x="${labelW}" y="${y + 2}" width="${w}" height="${barH - 4}" rx="5" fill="${item.color}"></rect>
        <text x="${labelW + w + 6}" y="${y + 17}" fill="currentColor" font-size="11" font-weight="600">${fmtNum(item.value)}${escapeHtml(unit)}</text>
      `;
    })
    .join("");

  $(containerId).innerHTML = `<svg viewBox="0 0 ${labelW + chartW + 84} ${totalH}" role="img" aria-label="${escapeHtml(containerId)}">${rows}</svg>`;
}

async function fetchBenchmarks() {
  const res = await fetch("/api/benchmarks");
  if (!res.ok) {
    $("bench-note").textContent = "尚未生成 benchmarks/results.json，请先运行 pnpm benchmark";
    return;
  }
  const data = await res.json();
  $("bench-note").textContent = `实测环境：${data.environment.evm} | 曲线：${data.environment.curve}`;

  const n1024 = data.scaling.filter((r) => r.datasetSize === 1024);
  renderBarChart(
    "chart-gas",
    [
      { label: "VecProof 单点", value: n1024.find((r) => r.scheme.includes("On-Demand"))?.evmTotalTxGas || 0, color: "#2563eb" },
      { label: "VecProof 隐私", value: n1024.find((r) => r.scheme.includes("Private"))?.evmTotalTxGas || 0, color: "#0f766e" },
      { label: "Groth16 基准", value: n1024.find((r) => r.scheme.includes("Groth16"))?.evmTotalTxGas || 0, color: "#dc2626" },
    ],
    " gas"
  );

  renderBarChart(
    "chart-size",
    [
      { label: "VecProof 压缩", value: n1024.find((r) => r.scheme.includes("On-Demand"))?.proofCompressedBytes || 0, color: "#2563eb" },
      { label: "VecProof 未压缩", value: n1024.find((r) => r.scheme.includes("On-Demand"))?.proofUncompressedBytes || 0, color: "#3b82f6" },
      { label: "Groth16 未压缩", value: n1024.find((r) => r.scheme.includes("Groth16"))?.proofUncompressedBytes || 0, color: "#dc2626" },
      { label: "Merkle N=1024", value: n1024.find((r) => r.scheme.includes("Merkle Tree"))?.proofUncompressedBytes || 0, color: "#d97706" },
    ],
    " B"
  );

  renderBarChart(
    "chart-verify",
    [
      { label: "VecProof 单点", value: n1024.find((r) => r.scheme.includes("On-Demand"))?.localVerifyMs || 0, color: "#2563eb" },
      { label: "VecProof 隐私", value: n1024.find((r) => r.scheme.includes("Private"))?.localVerifyMs || 0, color: "#0f766e" },
      { label: "Groth16 基准", value: n1024.find((r) => r.scheme.includes("Groth16"))?.localVerifyMs || 0, color: "#dc2626" },
    ],
    " ms"
  );

  const b16 = data.batching.find((b) => b.batchSize === 16);
  if (b16) {
    renderBarChart(
      "chart-batch",
      [
        { label: "VecProof BDFG20", value: b16.vecProofGas, color: "#2563eb" },
        { label: "Groth16 × 16", value: b16.groth16GasEstimate, color: "#dc2626" },
      ],
      " gas"
    );
  }

  $("bench-tbody").innerHTML = data.scaling
    .map(
      (r) => `
      <tr>
        <th>${r.datasetSize}</th>
        <td>${escapeHtml(r.scheme)}</td>
        <td class="mono">${r.queryProveMs}</td>
        <td class="mono">${r.localVerifyMs}</td>
        <td class="mono">${fmtNum(r.evmTotalTxGas)}</td>
        <td class="mono">${r.proofCompressedBytes} / ${r.proofUncompressedBytes}</td>
        <td>${escapeHtml(r.zeroKnowledge)}</td>
      </tr>`
    )
    .join("");
}

$("active-dataset").addEventListener("change", (ev) => {
  state.selectedDatasetId = Number(ev.target.value);
  state.selectedIndices = new Set([0]);
  renderActiveDataset();
});

$("publish-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("publish-btn");
  const fb = $("publish-feedback");
  btn.disabled = true;
  fb.className = "feedback";
  fb.textContent = "正在分块、生成向量承诺并上链…";
  try {
    const res = await fetch("/api/datasets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        label: $("ds-label").value,
        mode: $("ds-mode").value,
        chunkSize: Number($("ds-chunk-size").value),
        priceEth: $("ds-price").value,
        content: $("ds-content").value,
      }),
    });
    const out = await res.json();
    if (!res.ok) throw new Error(out.error || "发布失败");
    state.selectedDatasetId = out.datasetId;
    state.selectedIndices = new Set([0]);
    fb.textContent = `✓ 数据集 #${out.datasetId} 已上链！承诺 C=${out.commitmentCompressed.slice(0, 18)}…（Gas ${fmtNum(out.publishGasUsed)}）`;
    await fetchState();
  } catch (err) {
    fb.className = "feedback error";
    fb.textContent = `✗ ${err.message}`;
  } finally {
    btn.disabled = false;
  }
});

async function executeTrade(tamperChunk) {
  const box = $("trade-result");
  const indices = [...state.selectedIndices].sort((a, b) => a - b);
  if (indices.length === 0) {
    box.hidden = false;
    box.className = "result-box blocked";
    box.textContent = "请至少选择一个分块索引。";
    return;
  }

  $("trade-btn").disabled = true;
  $("tamper-btn").disabled = true;
  box.hidden = false;
  box.className = "result-box";
  box.textContent = tamperChunk ? "正在提交被篡改的数据摘要…" : "正在生成 ZK 证明并执行链上配对验证…";

  try {
    const res = await fetch("/api/trade", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        datasetId: state.selectedDatasetId,
        indices,
        tamperChunk,
      }),
    });
    const out = await res.json();
    if (out.ok) {
      const s = out.settlement;
      box.className = "result-box ok";
      box.innerHTML = `
        <div><strong>✓ 订单 #${out.orderId} 链上验真通过，托管资金已自动放款！</strong></div>
        <div>模式：<code>${escapeHtml(s.kind)}</code> | 证明大小：<strong>${s.proofCompressedBytes}B 压缩 / ${s.proofUncompressedBytes}B 未压缩</strong></div>
        <div>证明耗时：${s.proveTimeMs} ms | 链下验证耗时：${s.localVerifyTimeMs} ms | <strong>结算 Gas：${fmtNum(s.gasUsed)}</strong></div>
        <div>交易哈希：<span class="mono">${escapeHtml(s.txHash)}</span></div>
        ${s.buyerPedersenVerified !== undefined ? `<div>买方链下校验 Pedersen 承诺打开：<strong>${s.buyerPedersenVerified ? "通过 ✓" : "失败"}</strong>（链上零明文泄露）</div>` : ""}
      `;
    } else {
      box.className = "result-box blocked";
      box.innerHTML = `
        <div><strong>🛡 链上合约已拦截篡改证明！订单 #${out.orderId} 资金仍安全托管</strong></div>
        <div class="mono">${escapeHtml(out.blockedReason)}</div>
      `;
    }
    await fetchState();
  } catch (err) {
    box.className = "result-box blocked";
    box.textContent = `请求失败: ${err.message}`;
  } finally {
    $("trade-btn").disabled = false;
    $("tamper-btn").disabled = false;
  }
}

$("trade-btn").addEventListener("click", () => executeTrade(false));
$("tamper-btn").addEventListener("click", () => executeTrade(true));

fetchState();
fetchBenchmarks();
