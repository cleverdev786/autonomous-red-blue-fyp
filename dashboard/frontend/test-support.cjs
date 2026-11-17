const esbuild = require("esbuild");
const { createRequire } = require("node:module");
const path = require("node:path");
const load = createRequire(path.resolve("package.json"));
function compile(entry, requireModule = load) {
  const built = esbuild.buildSync({entryPoints:[entry],bundle:true,platform:"node",format:"cjs",
    packages:"external",write:false,jsx:"automatic",
    define:{"import.meta.env.VITE_API_BASE_URL":"undefined"}});
  const mod = {exports:{}};
  new Function("module","exports","require",built.outputFiles[0].text)(mod,mod.exports,requireModule);
  return mod.exports;
}
module.exports = {compile, load};
