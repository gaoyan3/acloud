import { defineConfig } from 'vite';

// The shell is a local source package; both resolve hooks against the app's
// React installation. Build only assets here, with no dependency on IAM.
export default defineConfig({
  resolve: { dedupe: ['react', 'react-dom', '@arco-design/web-react'] },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: { groups: [
          { name: 'react-runtime', test: /[\/]node_modules[\/](react|react-dom|scheduler)[\/]/ },
        ] },
      },
    },
  },
});
