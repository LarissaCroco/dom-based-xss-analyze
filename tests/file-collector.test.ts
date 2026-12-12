import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { FileCollector } from '../src/core/FileCollector';

function withTempDir(callback: (tempDir: string) => void): void {
    const tempDir = fs.mkdtempSync(
        path.join(os.tmpdir(), 'file-collector-')
    );

    try {
        callback(tempDir);
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

test('collects an explicitly selected file', () => {
    withTempDir((tempDir) => {
        const collector = new FileCollector();

        const filePath = path.join(tempDir, 'example.ts');
        fs.writeFileSync(filePath, '');

        assert.deepStrictEqual(
            collector.collectFiles(filePath),
            [filePath],
        );
    });
});

test('collects only supported file extensions', () => {
    withTempDir((tempDir) => {
        const collector = new FileCollector();

        const supported = [
            'app.ts',
            'component.tsx',
            'script.js',
            'widget.jsx',
            'module.mjs',
            'config.cjs',
            'profile.vue',
        ];

        const unsupported = [
            'README.md',
            'styles.css',
            'config.json',
            'notes.txt',
        ];

        for (const file of [...supported, ...unsupported]) {
            fs.writeFileSync(path.join(tempDir, file), '');
        }

        const expected = supported
            .map(file => path.join(tempDir, file))
            .sort();

        assert.deepStrictEqual(
            collector.collectFiles(tempDir),
            expected,
        );
    });
});

test('collects files recursively', () => {
    withTempDir((tempDir) => {
        const collector = new FileCollector();


        const nestedDir = path.join(tempDir, 'src', 'components');

        fs.mkdirSync(nestedDir, { recursive: true });

        const rootFile = path.join(tempDir, 'app.ts');
        const nestedFile = path.join(nestedDir, 'widget.ts');

        fs.writeFileSync(rootFile, '');
        fs.writeFileSync(nestedFile, '');

        assert.deepStrictEqual(
            collector.collectFiles(tempDir),
            [rootFile, nestedFile],
        );
    });
});

test('ignores excluded directories', () => {
    withTempDir((tempDir) => {
        const collector = new FileCollector();

        const ignoredDirectories = [
            'node_modules',
            'dist',
            'build',
            '.git',
            'coverage',
            'out',
        ];

        for (const directory of ignoredDirectories) {
            const dirPath = path.join(tempDir, directory);

            fs.mkdirSync(dirPath);
            fs.writeFileSync(path.join(dirPath, 'ignored.ts'), '');
        }

        const validFile = path.join(tempDir, 'app.ts');
        fs.writeFileSync(validFile, '');

        assert.deepStrictEqual(
            collector.collectFiles(tempDir),
            [validFile],
        );
    });
});

test('returns files in sorted order', () => {
    withTempDir((tempDir) => {
        const collector = new FileCollector();

        for (const file of ['z.ts', 'm.ts', 'a.ts']) {
            fs.writeFileSync(path.join(tempDir, file), '');
        }

        assert.deepStrictEqual(
            collector.collectFiles(tempDir),
            [
                path.join(tempDir, 'a.ts'),
                path.join(tempDir, 'm.ts'),
                path.join(tempDir, 'z.ts'),
            ],
        );
    });
});