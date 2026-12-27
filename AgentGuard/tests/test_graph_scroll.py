"""Offline interaction checks for readable, natively scrollable evidence graphs."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]


def run_scroll_check(assertions):
    binary = os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:
        pytest.skip('Node required for offline graph interaction check')
    harness = r"""
const fs=require('fs'), vm=require('vm'), assert=require('assert');
const source=fs.readFileSync('agentguard/core/workbench_assets/graph.js','utf8');
const listeners={}; let zoomCalls=0;
const canvas={clientWidth:800,clientHeight:400,scrollLeft:0,scrollTop:0,
  querySelectorAll(){return []},parentElement:{append(){}},
  addEventListener(name,fn){listeners[name]=fn},
  getBoundingClientRect(){return {left:0,top:0}}};
const nodes={canvas,'graph-svg':{style:{}},world:{setAttribute(k,v){this[k]=v}},'zoom-label':{}};
const $=id=>nodes[id];
let scale=1,panX=24,panY=22,originX=24,originY=22,graphWidth=500,graphHeight=1600;
function zoom(){zoomCalls++}
eval(source.slice(source.indexOf('function updateTransform()'),source.indexOf('function fitGraph()')));
eval(source.slice(source.indexOf("const canvas=$('canvas');"),source.indexOf('let drag=null;')));
"""
    completed = subprocess.run([binary, '-'], input=harness+assertions,
        text=True, capture_output=True, cwd=ROOT, timeout=10)
    assert completed.returncode == 0, completed.stderr


def test_plain_wheel_keeps_native_scroll_and_does_not_zoom():
    run_scroll_check(r"""
let prevented=false;
listeners.wheel({deltaY:120,clientX:100,clientY:100,ctrlKey:false,metaKey:false,
  preventDefault(){prevented=true}});
assert.equal(prevented,false,'ordinary wheel must remain native scrolling');
assert.equal(zoomCalls,0);
listeners.wheel({deltaY:-120,clientX:100,clientY:100,ctrlKey:true,
  preventDefault(){prevented=true}});
assert.equal(prevented,true);assert.equal(zoomCalls,1);
""")


def test_svg_extent_and_scroll_offset_keep_lower_nodes_reachable():
    run_scroll_check(r"""
updateTransform();
assert(parseFloat(nodes['graph-svg'].style.height)>1600,'SVG must expose the whole graph to native scroll');
canvas.scrollTop=700;listeners.scroll();
assert.equal(panY,originY-700,'native scroll must synchronize the existing pan/zoom camera');
panY=-900;updateTransform();
assert(canvas.scrollTop>=900,'locating a lower node must scroll instead of clipping negative coordinates');
assert(!nodes.world.transform.includes(',-900)'));
""")
