import * as fs from 'fs';
import * as path from 'path';

const ANALYZABLE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue']);
const IGNORED_DIRECTORIES = new Set(['node_modules', 'dist', 'build', '.git', 'coverage', 'out']);

export class FileCollector {
    collectFiles(targetPath: string): string[] {
        const stat = fs.statSync(targetPath);
        if (stat.isFile()) return [targetPath];

        const files: string[] = [];
        const walk = (dir: string): void => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
                if (entry.isDirectory()) {
                    if (!IGNORED_DIRECTORIES.has(entry.name)) walk(path.join(dir, entry.name));
                    continue;
                }
                if (ANALYZABLE_EXTENSIONS.has(path.extname(entry.name))) {
                    files.push(path.join(dir, entry.name));
                }
            }
        };
        walk(targetPath);
        return files.sort();
    }
}
