"""Deterministic native export; uses frozen development artifacts only."""
import argparse,hashlib,json
from pathlib import Path
import joblib,numpy as np
from .train import probabilities

def header(pack,ident):
    model=pack['model'];features=pack['features'];nodes=[];roots=[];kind=0;weights=[0.]*9;center=[0.]*9;scale=[1.]*9;intercept=0.
    if hasattr(model,'steps'):
        kind=1;scaler=model.steps[1][1];lr=model.steps[2][1]
        for j,idx in enumerate(features):weights[idx]=lr.coef_[0,j];center[idx]=scaler.mean_[j];scale[idx]=scaler.scale_[j]
        intercept=lr.intercept_[0]
    else:
        trees=model.estimators_ if hasattr(model,'estimators_') else [model]
        for tree in trees:
            t=tree.tree_;offset=len(nodes);roots.append(offset)
            for i in range(t.node_count):
                leaf=t.children_left[i]==-1;prob=float(t.value[i][0][1]/sum(t.value[i][0]))
                nodes.append((-1 if leaf else features[t.feature[i]],-1 if leaf else offset+int(t.children_left[i]),-1 if leaf else offset+int(t.children_right[i]),float(t.threshold[i]),prob))
    if not roots:roots=[0]
    if not nodes:nodes=[(-1,-1,-1,0.,0.)]
    fmt=lambda x:format(float(x),'.17g')
    s='#pragma once\n#include <array>\nnamespace sentinel::csvmodel {\n'
    s+='struct Node {int feature,left,right;double split,probability;};\n'
    s+=f'inline constexpr int kind={kind};\ninline constexpr double threshold={fmt(pack["threshold"])};\n'
    s+=f'inline constexpr const char* model_id="{ident}";\n'
    s+=f'inline constexpr std::array<Node,{len(nodes)}> nodes={{{{\n'+',\n'.join('{'+','.join([str(n[0]),str(n[1]),str(n[2]),fmt(n[3]),fmt(n[4])])+'}' for n in nodes)+'\n}};\n'
    s+=f'inline constexpr std::array<int,{len(roots)}> roots={{{{'+','.join(map(str,roots))+'}};\n'
    for name,v in [('weights',weights),('center',center),('scale',scale)]:s+=f'inline constexpr std::array<double,9> {name}={{{{'+','.join(map(fmt,v))+'}};\n'
    s+=f'inline constexpr double intercept={fmt(intercept)};\n}}\n';return s

def export(root,out):
    frozen=json.loads((root/'FROZEN.json').read_text());out.mkdir(parents=True,exist_ok=True);report={}
    for role in ('baseline','selected'):
        name=frozen[role];p=root/(name+'.joblib');digest=hashlib.sha256(p.read_bytes()).hexdigest()
        if digest!=frozen['artifacts'][name]:raise ValueError('frozen model hash mismatch')
        pack=joblib.load(p);text=header(pack,name);dest=out/('generated_'+role+'.hpp');dest.write_text(text)
        report[role]=dict(name=name,threshold=pack['threshold'],header_bytes=dest.stat().st_size,header_sha256=hashlib.sha256(dest.read_bytes()).hexdigest())
    (root/'EXPORT.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();export(a.cache,a.out)
