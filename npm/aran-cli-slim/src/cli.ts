import { runAranClient } from "./index.js";

runAranClient(process.argv.slice(2))
  .then((exitCode) => {
    process.exitCode = exitCode;
  })
  .catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`aran-cli-slim error: ${message}\n`);
    process.exitCode = 1;
  });
