import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'saml-binding-python-kit.zip', prefix: 'saml-binding-python-kit' }),
  ],
  base: '/crypto-lab-saml-binding/',
  build: {
    target: 'es2022',
    sourcemap: false,
  },
});
