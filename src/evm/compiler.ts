import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const solc = require("solc");

export interface CompiledContract {
  name: string;
  fileName: string;
  abi: any[];
  bytecode: string;
  deployedBytecode: string;
}

export interface CompilationResult {
  compilerVersion: string;
  contracts: Record<string, CompiledContract>;
}

const CONTRACTS_DIR = path.resolve(process.cwd(), "contracts");
const ARTIFACTS_DIR = path.resolve(process.cwd(), "artifacts");

export function compileContracts(saveArtifacts = true): CompilationResult {
  const files = fs
    .readdirSync(CONTRACTS_DIR)
    .filter((f) => f.endsWith(".sol"))
    .sort();

  const sources: Record<string, { content: string }> = {};
  for (const file of files) {
    sources[file] = {
      content: fs.readFileSync(path.join(CONTRACTS_DIR, file), "utf8"),
    };
  }

  const input = {
    language: "Solidity",
    sources,
    settings: {
      optimizer: {
        enabled: true,
        runs: 200,
      },
      viaIR: true,
      evmVersion: "cancun",
      outputSelection: {
        "*": {
          "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"],
        },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));

  if (output.errors) {
    const fatal = output.errors.filter((e: any) => e.severity === "error");
    if (fatal.length > 0) {
      throw new Error(
        `Solidity compilation failed:\n${fatal.map((e: any) => e.formattedMessage).join("\n")}`
      );
    }
    const warnings = output.errors.filter((e: any) => e.severity === "warning");
    for (const w of warnings) {
      console.warn(`[solc warning] ${w.message}`);
    }
  }

  const contracts: Record<string, CompiledContract> = {};
  for (const [fileName, fileContracts] of Object.entries<any>(output.contracts)) {
    for (const [contractName, data] of Object.entries<any>(fileContracts)) {
      const bytecode = data.evm?.bytecode?.object ?? "";
      const deployedBytecode = data.evm?.deployedBytecode?.object ?? "";
      if (!bytecode) continue;
      contracts[contractName] = {
        name: contractName,
        fileName,
        abi: data.abi,
        bytecode: "0x" + bytecode,
        deployedBytecode: "0x" + deployedBytecode,
      };
    }
  }

  if (saveArtifacts) {
    fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
    for (const [name, artifact] of Object.entries(contracts)) {
      fs.writeFileSync(
        path.join(ARTIFACTS_DIR, `${name}.json`),
        JSON.stringify(artifact, null, 2),
        "utf8"
      );
    }
  }

  return {
    compilerVersion: solc.version(),
    contracts,
  };
}

export function loadCompiledContract(name: string): CompiledContract {
  const filePath = path.join(ARTIFACTS_DIR, `${name}.json`);
  if (!fs.existsSync(filePath)) {
    compileContracts(true);
  }
  return JSON.parse(fs.readFileSync(filePath, "utf8")) as CompiledContract;
}
