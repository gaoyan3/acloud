import {defineConfig} from 'vite';

export default defineConfig({
  // The local console-shell package is a source link. Resolve its peer imports
  // against this application's React/Arco installation rather than nesting them.
  resolve: {dedupe: ['react','react-dom','@arco-design/web-react']},
});
