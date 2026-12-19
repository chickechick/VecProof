import fs from "node:fs";
import path from "node:path";
import { keccak_256 } from "@noble/hashes/sha3.js";

export interface StoredChunkMeta {
  index: number;
  byteLength: number;
  sha256OrKeccak: string;
  fileName: string;
}

export interface StoredDatasetManifest {
  cid: string;
  label: string;
  totalBytes: number;
  chunkSize: number;
  chunkCount: number;
  chunks: StoredChunkMeta[];
  createdAt: string;
}

const DEFAULT_STORE_ROOT = path.resolve(process.cwd(), "data", "store");

function keccakHex(data: Uint8Array): string {
  return "0x" + Buffer.from(keccak_256(data)).toString("hex");
}

/**
 * Local content-addressed off-chain storage (simulates IPFS/Filecoin).
 * Raw data chunks live strictly off-chain; only the vector commitment C is published on-chain.
 */
export class OffchainChunkStore {
  public readonly rootDir: string;

  constructor(rootDir = DEFAULT_STORE_ROOT) {
    this.rootDir = rootDir;
    fs.mkdirSync(this.rootDir, { recursive: true });
  }

  public putDataset(
    chunks: Uint8Array[],
    label: string,
    chunkSize: number
  ): { uri: string; manifest: StoredDatasetManifest } {
    const chunkMetas: StoredChunkMeta[] = [];
    const hashConcat = Buffer.concat(chunks.map((c) => Buffer.from(keccak_256(c))));
    const cid = "vc-" + Buffer.from(keccak_256(hashConcat)).subarray(0, 16).toString("hex");

    const datasetDir = path.join(this.rootDir, cid);
    fs.mkdirSync(datasetDir, { recursive: true });

    let totalBytes = 0;
    for (let i = 0; i < chunks.length; i++) {
      const fileName = `chunk-${String(i).padStart(4, "0")}.bin`;
      fs.writeFileSync(path.join(datasetDir, fileName), chunks[i]);
      totalBytes += chunks[i].length;
      chunkMetas.push({
        index: i,
        byteLength: chunks[i].length,
        sha256OrKeccak: keccakHex(chunks[i]),
        fileName,
      });
    }

    const manifest: StoredDatasetManifest = {
      cid,
      label,
      totalBytes,
      chunkSize,
      chunkCount: chunks.length,
      chunks: chunkMetas,
      createdAt: new Date().toISOString(),
    };

    fs.writeFileSync(path.join(datasetDir, "manifest.json"), JSON.stringify(manifest, null, 2), "utf8");
    return { uri: `vecstore://${cid}`, manifest };
  }

  public getChunk(cid: string, index: number): Uint8Array {
    const fileName = `chunk-${String(index).padStart(4, "0")}.bin`;
    const filePath = path.join(this.rootDir, cid, fileName);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Chunk ${index} not found for CID ${cid}`);
    }
    return new Uint8Array(fs.readFileSync(filePath));
  }

  public getManifest(cid: string): StoredDatasetManifest {
    const manifestPath = path.join(this.rootDir, cid, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`Manifest not found for CID ${cid}`);
    }
    return JSON.parse(fs.readFileSync(manifestPath, "utf8")) as StoredDatasetManifest;
  }

  /** Persists precomputed 64-byte uncompressed G1 opening proofs on disk (one flat binary file: N * 64 bytes) */
  public putProofIndex(cid: string, proofs: Array<{ x: bigint; y: bigint }>): {
    filePath: string;
    totalBytes: number;
  } {
    const filePath = path.join(this.rootDir, cid, "proofs.idx.bin");
    const buf = Buffer.alloc(proofs.length * 64);
    for (let i = 0; i < proofs.length; i++) {
      const xHex = proofs[i].x.toString(16).padStart(64, "0");
      const yHex = proofs[i].y.toString(16).padStart(64, "0");
      buf.write(xHex, i * 64, 32, "hex");
      buf.write(yHex, i * 64 + 32, 32, "hex");
    }
    fs.writeFileSync(filePath, buf);
    return { filePath, totalBytes: buf.length };
  }

  /** Reads a single precomputed 64-byte G1 proof directly from disk via positional read */
  public getProofFromDisk(cid: string, index: number): { x: bigint; y: bigint } {
    const filePath = path.join(this.rootDir, cid, "proofs.idx.bin");
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.alloc(64);
      const bytesRead = fs.readSync(fd, buf, 0, 64, index * 64);
      if (bytesRead !== 64) {
        throw new Error(`Proof index ${index} out of bounds for CID ${cid}`);
      }
      const x = BigInt("0x" + buf.subarray(0, 32).toString("hex"));
      const y = BigInt("0x" + buf.subarray(32, 64).toString("hex"));
      return { x, y };
    } finally {
      fs.closeSync(fd);
    }
  }

  public listDatasets(): StoredDatasetManifest[] {
    if (!fs.existsSync(this.rootDir)) return [];
    const entries = fs.readdirSync(this.rootDir, { withFileTypes: true });
    const out: StoredDatasetManifest[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const manifestPath = path.join(this.rootDir, entry.name, "manifest.json");
      if (fs.existsSync(manifestPath)) {
        out.push(JSON.parse(fs.readFileSync(manifestPath, "utf8")));
      }
    }
    return out;
  }
}
