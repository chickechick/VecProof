import { compileContracts } from "../src/evm/compiler.js";

const result = compileContracts(true);
console.log(`Compiled with solc ${result.compilerVersion}`);
for (const [name, contract] of Object.entries(result.contracts)) {
  const deployBytes = (contract.deployedBytecode.length - 2) / 2;
  console.log(`  ✓ ${name} (${contract.fileName}) — ${deployBytes} bytes deployed`);
}
