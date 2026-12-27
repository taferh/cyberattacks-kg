// Rebuild site/world.json: npm install world-atlas@2 topojson-client@3 d3-geo@3 i18n-iso-countries@7 && node scripts/build-world-map.mjs site/world.json
// Precomputes SVG paths per country (ISO 3166-1 alpha-2) from Natural Earth 1:110m (world-atlas), Equal Earth projection.
import { readFileSync, writeFileSync } from "fs";
import { feature } from "topojson-client";
import { geoEqualEarth, geoPath } from "d3-geo";
import countries from "i18n-iso-countries";
const topo = JSON.parse(readFileSync("node_modules/world-atlas/countries-110m.json"));
const fc = feature(topo, topo.objects.countries);
fc.features = fc.features.filter((f) => f.properties.name !== "Antarctica");
const W = 960, H = 440;
const proj = geoEqualEarth().fitExtent([[4, 4], [W - 4, H - 4]], fc);
const round = (s) => s.replace(/(\d+\.\d)\d+/g, "$1");
const out = { source: "Natural Earth 1:110m via world-atlas 2.0.2 (public domain / ISC); Equal Earth projection", viewBox: `0 0 ${W} ${H}`, countries: {}, other: [] };
for (const f of fc.features) {
  const d = round(geoPath(proj)(f) || "");
  const a2 = f.id ? countries.numericToAlpha2(f.id) : null;
  if (a2) out.countries[a2] = (out.countries[a2] ? out.countries[a2] : "") + d;
  else out.other.push(d);
}
writeFileSync(process.argv[2], JSON.stringify(out));
console.log(Object.keys(out.countries).length, "countries,", out.other.length, "without a code");
