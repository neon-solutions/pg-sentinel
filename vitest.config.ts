import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["factory/tests/**/*.test.ts", "web/src/**/*.test.ts"],
  },
});
