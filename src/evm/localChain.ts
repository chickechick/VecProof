import { Common, Hardfork, Mainnet } from "@ethereumjs/common";
import { createTx } from "@ethereumjs/tx";
import { Address, bytesToHex, createAccount, hexToBytes } from "@ethereumjs/util";
import { VM, createVM, runTx } from "@ethereumjs/vm";
import { Interface, Wallet } from "ethers";
import type { CompiledContract } from "./compiler.js";

export interface TestAccount {
  name: string;
  address: `0x${string}`;
  privateKey: Uint8Array;
  addrObj: Address;
}

export interface TxResult {
  txHash: string;
  gasUsed: bigint;
  executionGasUsed: bigint;
  returnData: Uint8Array;
  decodedReturn?: any;
  logs: Array<{ address: string; topics: string[]; data: string }>;
}

export interface CallResult {
  executionGasUsed: bigint;
  returnData: Uint8Array;
  decodedReturn: any;
}

function decodeRevertReason(returnValue: Uint8Array): string {
  if (!returnValue || returnValue.length === 0) return "execution reverted (empty)";
  try {
    const hex = bytesToHex(returnValue);
    if (hex.startsWith("0x08c379a0")) {
      const iface = new Interface(["error Error(string)"]);
      const parsed = iface.parseError(hex);
      if (parsed) return parsed.args[0];
    }
    if (hex.startsWith("0x4e487b71")) {
      const iface = new Interface(["error Panic(uint256)"]);
      const parsed = iface.parseError(hex);
      if (parsed) return `Panic(0x${parsed.args[0].toString(16)})`;
    }
    return `reverted with data ${hex.slice(0, 66)}`;
  } catch {
    return "execution reverted";
  }
}

/**
 * In-process Cancun Ethereum VM with authentic alt_bn128 precompile execution & exact Gas metering.
 * Zero external blockchain node required.
 */
export class LocalChain {
  public readonly common: Common;
  public readonly vm: VM;
  public readonly accounts: Record<string, TestAccount>;
  private blockNumber = 1n;
  private timestamp: bigint;

  private constructor(common: Common, vm: VM, accounts: Record<string, TestAccount>) {
    this.common = common;
    this.vm = vm;
    this.accounts = accounts;
    this.timestamp = BigInt(Math.floor(Date.now() / 1000));
  }

  public static async create(): Promise<LocalChain> {
    const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
    const vm = await createVM({ common });

    // Deterministic local test accounts (strictly local dev keys, zero real funds)
    const specs: Array<[string, string]> = [
      ["deployer", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"],
      ["seller", "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"],
      ["buyer", "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"],
      ["attacker", "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"],
    ];

    const accounts: Record<string, TestAccount> = {};
    const initialBalance = 100n * 10n ** 18n; // 100 ETH each

    for (const [name, pkHex] of specs) {
      const wallet = new Wallet(pkHex);
      const address = wallet.address as `0x${string}`;
      const addrObj = new Address(hexToBytes(address));
      await vm.stateManager.putAccount(
        addrObj,
        createAccount({ nonce: 0n, balance: initialBalance })
      );
      accounts[name] = {
        name,
        address,
        privateKey: hexToBytes(pkHex as `0x${string}`),
        addrObj,
      };
    }

    return new LocalChain(common, vm, accounts);
  }

  public async getBalance(addr: string): Promise<bigint> {
    const account = await this.vm.stateManager.getAccount(new Address(hexToBytes(addr as `0x${string}`)));
    return account?.balance ?? 0n;
  }

  public advanceTime(seconds: number | bigint): void {
    this.timestamp += BigInt(seconds);
    this.blockNumber += 1n;
  }

  private createBlockContext(): any {
    const ts = this.timestamp;
    const num = this.blockNumber;
    this.blockNumber += 1n;
    return {
      header: {
        number: num,
        timestamp: ts,
        gasLimit: 30_000_000n,
        baseFeePerGas: 0n,
        coinbase: this.accounts.deployer.addrObj,
        prevRandao: new Uint8Array(32),
      },
    };
  }

  public async deployContract(
    fromName: string,
    compiled: CompiledContract,
    constructorArgs: any[] = []
  ): Promise<{ address: `0x${string}`; gasUsed: bigint; txHash: string }> {
    const sender = this.accounts[fromName];
    if (!sender) throw new Error(`Unknown account: ${fromName}`);

    const iface = new Interface(compiled.abi);
    const encodedArgs = constructorArgs.length > 0 ? iface.encodeDeploy(constructorArgs) : "0x";
    const initCode = (compiled.bytecode + encodedArgs.slice(2)) as `0x${string}`;

    const accountState = await this.vm.stateManager.getAccount(sender.addrObj);
    const nonce = accountState?.nonce ?? 0n;

    const tx = createTx(
      {
        type: 0,
        nonce,
        gasPrice: 1n,
        gasLimit: 10_000_000n,
        data: hexToBytes(initCode),
      },
      { common: this.common }
    ).sign(sender.privateKey);

    const result = await runTx(this.vm, {
      tx,
      block: this.createBlockContext(),
      skipBalance: false,
      skipNonce: false,
      skipHardForkValidation: true,
    });

    if (result.execResult.exceptionError) {
      throw new Error(
        `Deploy ${compiled.name} failed: ${decodeRevertReason(result.execResult.returnValue)}`
      );
    }
    if (!result.createdAddress) {
      throw new Error(`Deploy ${compiled.name} did not return createdAddress`);
    }

    return {
      address: result.createdAddress.toString() as `0x${string}`,
      gasUsed: result.totalGasSpent,
      txHash: bytesToHex(tx.hash()),
    };
  }

  public async sendTx(
    fromName: string,
    to: `0x${string}`,
    abi: any[],
    method: string,
    args: any[] = [],
    value = 0n
  ): Promise<TxResult> {
    const sender = this.accounts[fromName];
    if (!sender) throw new Error(`Unknown account: ${fromName}`);

    const iface = new Interface(abi);
    const calldata = iface.encodeFunctionData(method, args) as `0x${string}`;
    const accountState = await this.vm.stateManager.getAccount(sender.addrObj);
    const nonce = accountState?.nonce ?? 0n;

    const tx = createTx(
      {
        type: 0,
        nonce,
        gasPrice: 1n,
        gasLimit: 5_000_000n,
        to: hexToBytes(to),
        value,
        data: hexToBytes(calldata),
      },
      { common: this.common }
    ).sign(sender.privateKey);

    const result = await runTx(this.vm, {
      tx,
      block: this.createBlockContext(),
      skipBalance: false,
      skipNonce: false,
      skipHardForkValidation: true,
    });

    if (result.execResult.exceptionError) {
      throw new Error(
        `Tx ${method} reverted: ${decodeRevertReason(result.execResult.returnValue)}`
      );
    }

    let decodedReturn: any = undefined;
    if (result.execResult.returnValue.length > 0) {
      try {
        decodedReturn = iface.decodeFunctionResult(method, result.execResult.returnValue);
      } catch {
        // leave undefined if void/unparseable
      }
    }

    const logs = (result.receipt.logs ?? []).map((log) => ({
      address: bytesToHex(log[0]),
      topics: log[1].map((t) => bytesToHex(t)),
      data: bytesToHex(log[2]),
    }));

    return {
      txHash: bytesToHex(tx.hash()),
      gasUsed: result.totalGasSpent,
      executionGasUsed: result.execResult.executionGasUsed,
      returnData: result.execResult.returnValue,
      decodedReturn,
      logs,
    };
  }

  /** Executes a read-only call while also returning exact EVM executionGasUsed */
  public async callView(
    fromName: string,
    to: `0x${string}`,
    abi: any[],
    method: string,
    args: any[] = []
  ): Promise<CallResult> {
    const sender = this.accounts[fromName];
    if (!sender) throw new Error(`Unknown account: ${fromName}`);

    const iface = new Interface(abi);
    const calldata = iface.encodeFunctionData(method, args) as `0x${string}`;

    const res = await this.vm.evm.runCall({
      caller: sender.addrObj,
      to: new Address(hexToBytes(to)),
      data: hexToBytes(calldata),
      gasLimit: 5_000_000n,
      block: this.createBlockContext(),
    });

    if (res.execResult.exceptionError) {
      throw new Error(
        `Call ${method} reverted: ${decodeRevertReason(res.execResult.returnValue)}`
      );
    }

    const decodedReturn = iface.decodeFunctionResult(method, res.execResult.returnValue);
    return {
      executionGasUsed: res.execResult.executionGasUsed,
      returnData: res.execResult.returnValue,
      decodedReturn,
    };
  }

  /** Measures real transaction Gas (21k base + calldata intrinsic + execution) for a view/pure call */
  public async estimateCallTxGas(
    fromName: string,
    to: `0x${string}`,
    abi: any[],
    method: string,
    args: any[] = []
  ): Promise<{ txGasUsed: bigint; executionGasUsed: bigint; decodedReturn: any }> {
    const sender = this.accounts[fromName];
    const iface = new Interface(abi);
    const calldata = iface.encodeFunctionData(method, args) as `0x${string}`;
    const accountState = await this.vm.stateManager.getAccount(sender.addrObj);
    const nonce = accountState?.nonce ?? 0n;

    const tx = createTx(
      {
        type: 0,
        nonce,
        gasPrice: 1n,
        gasLimit: 5_000_000n,
        to: hexToBytes(to),
        value: 0n,
        data: hexToBytes(calldata),
      },
      { common: this.common }
    ).sign(sender.privateKey);

    const res = await runTx(this.vm, {
      tx,
      block: this.createBlockContext(),
      skipBalance: false,
      skipNonce: false,
      skipHardForkValidation: true,
    });

    if (res.execResult.exceptionError) {
      throw new Error(`Call ${method} reverted: ${decodeRevertReason(res.execResult.returnValue)}`);
    }

    return {
      txGasUsed: res.totalGasSpent,
      executionGasUsed: res.execResult.executionGasUsed,
      decodedReturn: iface.decodeFunctionResult(method, res.execResult.returnValue),
    };
  }
}
