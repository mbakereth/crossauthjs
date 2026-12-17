import { defineConfig } from 'vitest/config';
import { resolve } from 'path';

export default defineConfig({
  /*root: '.',
  esbuild: {
    tsconfigRaw: '{}',
  },*/
  test: {
    include: ['src/**/*.{test,spec}.{js,ts}'],
    clearMocks: true,
    globals: true,
    //setupFiles: ['dotenv-flow/config'] //this line,
  },
  /*resolve: {
    alias: [{ find: '~', replacement: resolve(__dirname, 'src') }],
  },*/
});

