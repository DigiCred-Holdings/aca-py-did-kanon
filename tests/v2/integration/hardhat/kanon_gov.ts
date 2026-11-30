// Test helper: runs a list of VDR governance calls as one proposal on a local hardhat node.
// Run from a contracts checkout: KANON_GOV_INPUT=<json> npx hardhat run <this file> --network localhost
import { readFileSync } from "fs";
import { join } from "path";

interface GovCall {
  target: "orgRegistry" | "didRegistry" | "schemaRegistry" | "credDefRegistry" | "revocationRegistry";
  method: string;
  args: unknown[];
}

interface GovInput {
  deployment: string;
  vdr: string;
  description: string;
  calls: GovCall[];
}

const CONTRACT_NAMES: Record<GovCall["target"], string> = {
  orgRegistry: "KanonOrgRegistry",
  didRegistry: "KanonDidRegistry",
  schemaRegistry: "KanonSchemaRegistry",
  credDefRegistry: "KanonCredDefRegistry",
  revocationRegistry: "KanonRevocationRegistry",
};

async function main(): Promise<void> {
  const inputPath = process.env.KANON_GOV_INPUT;
  if (!inputPath) throw new Error("KANON_GOV_INPUT is not set");
  const input = JSON.parse(readFileSync(inputPath, "utf8")) as GovInput;
  const deployment = JSON.parse(readFileSync(input.deployment, "utf8"));
  const vdr = deployment.vdrs[input.vdr];
  if (!vdr) throw new Error(`VDR ${input.vdr} is not in ${input.deployment}`);

  // This file sits outside the contracts checkout, so hardhat and lib.ts come from the cwd, not imports.
  const { ethers } = (globalThis as unknown as { hre: { ethers: any } }).hre;
  const lib = await import(join(process.cwd(), "scripts", "v2", "lib"));
  const [, memberA, memberB, memberC] = await ethers.getSigners();
  const governor = await ethers.getContractAt("KanonGovernor", vdr.governor);

  const targets: string[] = [];
  const calldatas: string[] = [];
  for (const call of input.calls) {
    const contract = await ethers.getContractAt(CONTRACT_NAMES[call.target], vdr[call.target]);
    targets.push(vdr[call.target]);
    calldatas.push(contract.interface.encodeFunctionData(call.method, call.args));
  }
  const proposalId: bigint = await lib.proposeAndExecute(
    governor,
    targets,
    targets.map(() => 0n),
    calldatas,
    input.description,
    [memberA, memberB, memberC],
  );
  console.log(JSON.stringify({ proposalId: proposalId.toString() }));
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
