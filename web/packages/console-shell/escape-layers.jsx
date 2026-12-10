import React,{forwardRef,useLayoutEffect,useRef,useState} from 'react';
import {Modal,Drawer,Dropdown,Popover,Popconfirm,Select} from '@arco-design/web-react';
import {createEscapeStack} from './escape-stack.mjs';

const stacks=new WeakMap();
export function registerEscapeLayer(close){
  let stack=stacks.get(document);
  if(!stack){stack=createEscapeStack(document);stacks.set(document,stack);}
  return stack.add(close);
}
export function useEscapeLayer(open,close){
  const current=useRef(close);
  useLayoutEffect(()=>{current.current=close;});
  useLayoutEffect(()=>{
    if(open)return registerEscapeLayer(event=>current.current?.(event));
  },[open]);
}

function dialog(Component){
  return forwardRef(function EscapeDialog({visible,escToExit=true,confirmLoading,onCancel,...props},ref){
    useEscapeLayer(visible,event=>{if(escToExit&&!confirmLoading)onCancel?.(event);});
    return <Component {...props} ref={ref} visible={visible} escToExit={escToExit}
      confirmLoading={confirmLoading} onCancel={onCancel}/>;
  });
}

function popup(Component){
  return forwardRef(function EscapePopup({popupVisible,defaultPopupVisible,onVisibleChange,triggerProps,...props},ref){
    const [local,setLocal]=useState(Boolean(defaultPopupVisible));
    const opener=useRef(null);
    const open=popupVisible??local;
    function change(next){
      if(next&&!open)opener.current=document.activeElement;
      setLocal(next);
      onVisibleChange?.(next);
    }
    useEscapeLayer(open,()=>{
      change(false);
      // This path bypasses Arco's natural visibility callback; notify both hooks.
      triggerProps?.onVisibleChange?.(false);
      opener.current?.focus({preventScroll:true});
    });
    return <Component {...props} ref={ref} popupVisible={open} onVisibleChange={change} triggerProps={triggerProps}/>;
  });
}

export const EscapeModal=dialog(Modal);
export const EscapeDrawer=dialog(Drawer);
export const EscapeDropdown=popup(Dropdown);
export const EscapePopover=popup(Popover);
export const EscapePopconfirm=popup(Popconfirm);
export const EscapeSelect=popup(Select);
