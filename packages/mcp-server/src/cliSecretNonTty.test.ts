import { describe, expect, it } from "@secretvault/testing";
import { handleSecretCli } from "./cli/secret.js";

describe("secret CLI interactive subcommands require a terminal", () => {
  for (const subcommand of ["create", "rotate", "delete"]) {
    it(`refuses 'secret ${subcommand}' when stdin is not a TTY`, async () => {
      const originalExit = process.exit;
      const originalError = console.error;
      const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
      const output: string[] = [];
      let exitCode: number | undefined;
      let exited = false;

      Object.defineProperty(process.stdin, "isTTY", { value: false, configurable: true });
      process.exit = ((code?: number) => {
        exitCode = code;
        throw new Error("process.exit");
      }) as typeof process.exit;
      console.error = (...args: unknown[]) => output.push(args.map(String).join(" "));

      try {
        await handleSecretCli(["secret", subcommand]);
      } catch (err) {
        if ((err as Error).message !== "process.exit") throw err;
        exited = true;
      } finally {
        process.exit = originalExit;
        console.error = originalError;
        if (originalIsTTY) Object.defineProperty(process.stdin, "isTTY", originalIsTTY);
        else delete (process.stdin as unknown as { isTTY?: boolean }).isTTY;
      }

      expect(exited).toBe(true);
      expect(exitCode).toBe(1);
      expect(output.join("\n")).toMatch(/requires an interactive terminal/i);
    });
  }
});
