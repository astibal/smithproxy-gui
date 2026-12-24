import {parseSync, Visitor} from 'vite';
import {defineConfig} from 'vitest/config';

export default defineConfig({
  base: './',
  plugins: [{
    name: 'compact-lit-indentation',
    enforce: 'pre',
    apply: 'build',
    transform(code, id) {
      if (!id.endsWith('.ts') || id.includes('/node_modules/') || !code.includes('html`')) return;
      // Preserve line breaks, attributes and embedded JS. Only remove indentation
      // from static markup. Skip whitespace-sensitive templates altogether.
      const {program} = parseSync(id, code);
      const parts: Array<{start: number; end: number}> = [];
      new Visitor({
        TaggedTemplateExpression({tag, quasi}) {
          if (tag.type !== 'Identifier' || tag.name !== 'html') return;
          if (quasi.quasis.some(part => /<(?:pre|textarea|code)\b/i.test(part.value.raw))) return;
          parts.push(...quasi.quasis);
        },
      }).visit(program);
      let result = '';
      let offset = 0;
      for (const part of parts.sort((a, b) => a.start - b.start)) {
        const start = part.start;
        result += code.slice(offset, start) + code.slice(start, part.end).replace(/\n +/g, '\n');
        offset = part.end;
      }
      return result + code.slice(offset);
    },
  }],
  build: {
    sourcemap: false,
    target: 'es2022',
    // Lit templates compress substantially; production-assets.mjs enforces the
    // transfer-size budget while this limit still catches unexpected raw growth.
    chunkSizeWarningLimit: 800,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/[name]-[hash].js',
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
  server: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
  },
  test: {
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'html'],
      exclude: ['tests/**'],
      thresholds: {
        statements: 83,
        branches: 82,
        functions: 94,
        lines: 88,
      },
    },
  },
});
