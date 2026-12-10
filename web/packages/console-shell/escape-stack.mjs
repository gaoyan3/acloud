// Keep an Escape press scoped to one open layer, including portalled menus.
export function createEscapeStack(target){
  const layers=[];
  function escape(event){
    if(event.key!=='Escape'||event.isComposing||event.keyCode===229||!layers.length)return;
    event.preventDefault();
    event.stopPropagation();
    if(!event.repeat)layers.at(-1).close(event);
  }
  return {
    add(close){
      const layer={close};
      if(!layers.length)target.addEventListener('keydown',escape,true);
      layers.push(layer);
      return ()=>{
        const index=layers.indexOf(layer);
        if(index<0)return;
        layers.splice(index,1);
        if(!layers.length)target.removeEventListener('keydown',escape,true);
      };
    }
  };
}
