import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

// Keep module names outside the public web root. Bind each attribution to
// the exact bytes copied into the packaged gateway.
export default {
  plugins: [{
    name: "release-attribution",
    apply: "build",
    writeBundle(_, bundle) {
      if (!process.env.RELEASE_ATTRIBUTION) return;
      const chunks = {};
      for (const [file, entry] of Object.entries(bundle)) {
        if (entry.type !== "chunk") continue;
        const packages = new Set();
        for (const id of Object.keys(entry.modules)) {
          const match = id.replaceAll("\\", "/").match(/node_modules\/(?:@[^/]+\/)?[^/?\0]+/g);
          if (match) packages.add(match.join("/"));
        }
        chunks[file] = {
          sha256: createHash("sha256").update(entry.code).digest("hex"),
          packages: [...packages].sort(),
        };
      }
      writeFileSync(process.env.RELEASE_ATTRIBUTION, JSON.stringify(chunks));
    },
  }],
};
