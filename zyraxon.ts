// The deploy contract for this project.
export default {
  name: "zyraxon-e2e",
  framework: "static",
  runtime: "static",
  build: {
    command: "echo prebuilt",
    outDir: "dist",
  },
  preview: {
    command: "npx serve dist",
    port: 5173,
  },
};
