import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  // Relative asset URLs let the built app run from any subdirectory, including
  // GitHub Pages project sites or a plain file server.
  base: './',
  plugins: [react()],
});
