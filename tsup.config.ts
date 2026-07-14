import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["cjs"],
  platform: "node",
  target: "node22",
  dts: true,
  sourcemap: false,
  clean: true,
  external: ["playwright"],
  treeshake: true
});

