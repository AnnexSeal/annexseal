import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { computeSha512Hex } from '@annexseal/core';

export function hashArtifactsDirectory(dirPath: string): Record<string, string> {
  const result: Record<string, string> = {};
  const walk = (current: string): void => {
    for (const entry of readdirSync(current)) {
      const full = join(current, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const bytes = readFileSync(full);
        const digest = computeSha512Hex(new Uint8Array(bytes));
        result[basename(full)] = digest;
      }
    }
  };
  walk(dirPath);
  return result;
}
