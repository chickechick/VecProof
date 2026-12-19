import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { formatEther } from "ethers";
import { VecProofService } from "../src/market/service.js";
import type { PrivacyMode } from "../src/crypto/kzg.js";

const PORT = Number(process.env.PORT || 4173);
const WEB_DIR = path.resolve(process.cwd(), "web");
const BENCHMARK_FILE = path.resolve(process.cwd(), "benchmarks", "results.json");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function sendJson(res: http.ServerResponse, status: number, data: unknown) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(
    JSON.stringify(data, (_k, v) => (typeof v === "bigint" ? v.toString() : v))
  );
}

async function readBody(req: http.IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function main() {
  console.log("Bootstrapping VecProof local Cancun EVM & contracts...");
  const svc = await VecProofService.bootstrap(64);

  // Seed one default sample dataset so the dashboard feels alive immediately
  const sampleText = JSON.stringify(
    {
      name: "智能网联车辆路测数据集 v1.4",
      city: "Shanghai-Lingang",
      records: Array.from({ length: 36 }, (_, i) => ({
        frame: 1000 + i,
        speed: 42 + (i % 19),
        lidarPts: 18400 + i * 120,
        weather: i % 3 === 0 ? "clear" : "cloudy",
      })),
    },
    null,
    2
  );
  await svc.publishDataset({
    label: "智能网联车辆路测数据集 v1.4",
    content: sampleText,
    chunkSize: 192,
    priceEth: "0.5",
    mode: "PublicZK",
  });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const p = url.pathname;

      if (req.method === "GET" && p === "/api/state") {
        const sellerBal = await svc.chain.getBalance(svc.chain.accounts.seller.address);
        const buyerBal = await svc.chain.getBalance(svc.chain.accounts.buyer.address);
        const datasets = Array.from(svc.datasets.values()).map((d) => ({
          datasetId: d.datasetId,
          label: d.label,
          seller: d.seller,
          mode: d.mode,
          priceEth: d.priceEth,
          chunkSize: d.chunkSize,
          chunkCount: d.chunkCount,
          domainSize: d.domainSize,
          offchainUri: d.offchainUri,
          cid: d.cid,
          commitmentCompressed: d.commitmentCompressed,
          commitmentUncompressed: d.commitmentUncompressed,
          commitTimeMs: Number(d.commitTimeMs.toFixed(2)),
          publishTxHash: d.publishTxHash,
          publishGasUsed: d.publishGasUsed.toString(),
          chunks: d.manifest.chunks.map((c) => ({
            index: c.index,
            byteLength: c.byteLength,
            hashPreview: c.sha256OrKeccak.slice(0, 14) + "…",
            preview: Buffer.from(d.rawChunks[c.index] ?? []).toString("utf8").slice(0, 72),
          })),
        }));
        const orders = Array.from(svc.orders.values()).map((o) => ({
          orderId: o.orderId,
          datasetId: o.datasetId,
          buyer: o.buyer,
          queryIndices: o.queryIndices,
          escrowEth: formatEther(o.escrowWei),
          createTxHash: o.createTxHash,
          createGasUsed: o.createGasUsed.toString(),
          status: o.status,
          settlement: o.settlement
            ? {
                ...o.settlement,
                gasUsed: o.settlement.gasUsed.toString(),
                proveTimeMs: Number(o.settlement.proveTimeMs.toFixed(2)),
                localVerifyTimeMs: Number(o.settlement.localVerifyTimeMs.toFixed(2)),
              }
            : null,
        }));

        return sendJson(res, 200, {
          contracts: {
            verifier: svc.verifierAddress,
            market: svc.marketAddress,
          },
          accounts: {
            seller: { address: svc.chain.accounts.seller.address, balanceEth: formatEther(sellerBal) },
            buyer: { address: svc.chain.accounts.buyer.address, balanceEth: formatEther(buyerBal) },
          },
          datasets,
          orders,
        });
      }

      if (req.method === "GET" && p === "/api/benchmarks") {
        if (!fs.existsSync(BENCHMARK_FILE)) {
          return sendJson(res, 404, { error: "Run `pnpm benchmark` first." });
        }
        const data = JSON.parse(fs.readFileSync(BENCHMARK_FILE, "utf8"));
        return sendJson(res, 200, data);
      }

      if (req.method === "POST" && p === "/api/datasets") {
        const body = await readBody(req);
        const label = String(body.label || "未命名数据集").trim();
        const content = String(body.content || "");
        const chunkSize = Math.max(16, Math.min(2048, Number(body.chunkSize || 128)));
        const priceEth = String(body.priceEth || "0.5");
        const mode: PrivacyMode = body.mode === "PrivatePedersenZK" ? "PrivatePedersenZK" : "PublicZK";
        if (!content.length) return sendJson(res, 400, { error: "数据集内容不能为空" });

        const ds = await svc.publishDataset({ label, content, chunkSize, priceEth, mode });
        return sendJson(res, 201, {
          datasetId: ds.datasetId,
          commitmentCompressed: ds.commitmentCompressed,
          publishTxHash: ds.publishTxHash,
          publishGasUsed: ds.publishGasUsed.toString(),
        });
      }

      if (req.method === "POST" && p === "/api/trade") {
        const body = await readBody(req);
        const datasetId = Number(body.datasetId);
        const rawIndices: number[] = Array.isArray(body.indices) ? body.indices.map(Number) : [];
        const indices = Array.from(new Set(rawIndices)).filter((n) => Number.isInteger(n) && n >= 0);
        const tamperChunk = Boolean(body.tamperChunk);

        if (!svc.datasets.has(datasetId)) {
          return sendJson(res, 404, { error: "数据集不存在" });
        }
        if (indices.length === 0) {
          return sendJson(res, 400, { error: "请至少选择一个分块索引" });
        }

        const order = await svc.createOrder(datasetId, indices);
        try {
          const settled = await svc.settleOrder(order.orderId, { tamperChunk });
          return sendJson(res, 200, {
            ok: true,
            orderId: settled.orderId,
            status: settled.status,
            settlement: {
              ...settled.settlement!,
              gasUsed: settled.settlement!.gasUsed.toString(),
              proveTimeMs: Number(settled.settlement!.proveTimeMs.toFixed(2)),
              localVerifyTimeMs: Number(settled.settlement!.localVerifyTimeMs.toFixed(2)),
            },
          });
        } catch (err: any) {
          return sendJson(res, 200, {
            ok: false,
            orderId: order.orderId,
            status: "Escrowed",
            blockedReason: err?.message || "Proof rejected by contract",
          });
        }
      }

      // Static files
      const safePath = p === "/" ? "/index.html" : p;
      const fullPath = path.resolve(WEB_DIR, "." + safePath);
      if (!fullPath.startsWith(WEB_DIR) || !fs.existsSync(fullPath)) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const ext = path.extname(fullPath);
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(fullPath).pipe(res);
    } catch (err: any) {
      console.error("[server error]", err);
      sendJson(res, 500, { error: err?.message || "Internal server error" });
    }
  });

  server.listen(PORT, "127.0.0.1", () => {
    console.log(`\n🚀 VecProof Interactive Demo running at http://127.0.0.1:${PORT}`);
    console.log(`   VecProofVerifier: ${svc.verifierAddress}`);
    console.log(`   VecProofMarket  : ${svc.marketAddress}\n`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
