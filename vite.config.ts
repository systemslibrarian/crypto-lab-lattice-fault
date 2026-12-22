import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'lattice-fault-python-kit.zip', prefix: 'lattice-fault-python-kit' }),
  ],
  base: '/crypto-lab-lattice-fault/',
  build: { target: 'es2022' },
});
