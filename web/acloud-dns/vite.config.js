import {defineConfig} from 'vite';

export default defineConfig({
  // The shared console shell is a source link; it must use this app's React.
  resolve:{dedupe:['react','react-dom','@arco-design/web-react']},
  build:{
    rolldownOptions:{
      output:{
        codeSplitting:{groups:[
          {name:'react-runtime',test:/[/]node_modules[/](react|react-dom|scheduler)[/]/},
        ]},
      },
    },
  },
});
