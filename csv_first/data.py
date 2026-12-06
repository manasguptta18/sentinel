"""Pinned CSV members, streaming audit and native nine-feature derivation."""
import argparse, collections, csv, hashlib, io, json, struct, subprocess, sys, zlib, binascii
from decimal import Decimal, InvalidOperation
from pathlib import Path
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'docs/research/cicids-live/hf-pilot'))
import ranges
MEMBERS=json.loads((ROOT/'docs/research/cicids-live/hf-pilot/zip-members.json').read_text())
FAMILIES=['BENIGN','FTP-Patator','SSH-Patator','DoS slowloris','DoS Slowhttptest','DoS Hulk','DoS GoldenEye','Heartbleed','Web Attack – Brute Force','Web Attack – XSS','Web Attack – Sql Injection','Infiltration','Bot','DDoS','PortScan']
NAMES=['duration_s','packets','payload_bytes','payload_max','payload_mean','mean_gap_s','minority_packet_fraction','payload_bytes_per_s','packets_per_s']

def integer(s):
    d=Decimal(s.strip())
    if not d.is_finite() or d!=d.to_integral_value() or not 0<=d<=2**53:raise ValueError('invalid base measurement')
    return int(d)

def member_lines(m,cache,reuse):
    name=m['name'];day=Path(name).name.split('-')[0]
    existing={'Tuesday':reuse.parent/'hf-cic-parity/Tuesday-labels.csv','Wednesday':reuse/'Wednesday.csv'}
    if day=='Thursday' and 'Morning' in name:existing[day]=reuse/'Thursday.csv'
    crc=0;size=0;sha=hashlib.sha256();pending=b''
    def pieces():
        if day in existing and existing[day].exists():
            with existing[day].open('rb') as f:
                while b:=f.read(4*1024**2):yield b
            return
        h=ranges.fetch('bencorn','csvs/GeneratedLabelledFlows.zip',m['offset'],200,Path(name).name+'-header')
        fields=struct.unpack_from('<4s5H3L2H',h)
        if fields[0]!=b'PK\x03\x04' or fields[3]!=8:raise ValueError('unexpected ZIP member')
        start=m['offset']+30+fields[-2]+fields[-1];inflater=zlib.decompressobj(-15)
        for i in range(0,m['compressed_size'],4*1024**2):
            b=ranges.fetch('bencorn','csvs/GeneratedLabelledFlows.zip',start+i,min(4*1024**2,m['compressed_size']-i),Path(name).name+f'-{i}.deflate')
            yield inflater.decompress(b)
        if not inflater.eof:raise ValueError('incomplete deflate member')
    for b in pieces():
        crc=binascii.crc32(b,crc);size+=len(b);sha.update(b)
        if size>m['uncompressed_size']:raise ValueError('inflated size exceeded')
        lines=(pending+b).split(b'\n');pending=lines.pop()
        for line in lines:yield line+b'\n'
    if pending:yield pending
    if size!=m['uncompressed_size'] or crc!=m['crc32']:raise ValueError('member CRC/size mismatch')
    RECEIPTS.append(dict(name=name,bytes=size,crc32=crc,sha256=sha.hexdigest()))

RECEIPTS=[]

def prepare(cache,reuse,binary):
    if (cache/'FROZEN.json').exists() or (cache/'TEST_LEDGER.json').exists():raise RuntimeError('preserve frozen dataset; use a new cache for a new experiment')
    cache.mkdir(parents=True,exist_ok=True);ranges.ROOT=cache;ranges.LIMIT=256*1024**2
    parts={'train':[],'validation':[],'test':[]};labels={k:[] for k in parts};family={k:[] for k in parts};days={k:[] for k in parts}
    summaries=[]
    chosen=[m for m in MEMBERS if m['method']==8 and 'Monday' not in m['name']]
    for m in chosen:
        day=Path(m['name']).name.split('-')[0];partition='train' if day in ('Tuesday','Wednesday') else 'validation' if day=='Thursday' else 'test'
        dayid=['Tuesday','Wednesday','Thursday','Friday'].index(day)
        counters=collections.Counter();admitted=collections.Counter();batch=[];meta=[]
        def flush():
            if not batch:return
            output=subprocess.run([str(binary)],input='\n'.join(batch)+'\n',text=True,capture_output=True,check=True,timeout=30).stdout.splitlines()
            if len(output)!=len(meta):raise ValueError('native result count')
            for out,code in zip(output,meta):
                if out=='unknown':counters['native_numeric_exclusion']+=1;continue
                x=[float(v) for v in out.split(',')]
                if len(x)!=9 or not np.isfinite(x).all():raise ValueError('invalid native vector')
                parts[partition].append(x);labels[partition].append(int(code!=0));family[partition].append(code);days[partition].append(dayid);admitted[FAMILIES[code]]+=1
            batch.clear();meta.clear()
        source=member_lines(m,cache,reuse);header=[h.strip() for h in next(csv.reader([next(source).decode('cp1252')]))]
        if len(header)!=85:raise ValueError('not original85-column schema')
        for raw in source:
            counters['rows']+=1
            values=next(csv.reader([raw.decode('cp1252')]))
            if len(values)!=len(header):counters['invalid_width']+=1;continue
            if not any(v.strip() for v in values):counters['empty']+=1;continue
            r=dict(zip(header,values));label=r['Label'].strip()
            if label not in FAMILIES:counters['unknown_label']+=1;continue
            try:
                if integer(r['Protocol'])!=6:counters['unsupported_protocol']+=1;continue
                base=[integer(r['Total Fwd Packets']),integer(r['Total Backward Packets']),integer(r['Total Length of Fwd Packets'])+integer(r['Total Length of Bwd Packets']),integer(r['Max Packet Length']),integer(r['Flow Duration'])]
            except (ValueError,InvalidOperation,KeyError):counters['invalid_base']+=1;continue
            batch.append(','.join(map(str,base)));meta.append(FAMILIES.index(label))
            if len(batch)==4096:flush()
        flush();summaries.append(dict(member=m['name'],partition=partition,counters=dict(counters),admitted=dict(admitted)))
        print(day,m['name'],dict(admitted),flush=True)
    for p in parts:
        x=np.asarray(parts[p],dtype=np.float64);y=np.asarray(labels[p],dtype=np.uint8);f=np.asarray(family[p],dtype=np.uint8);d=np.asarray(days[p],dtype=np.uint8)
        np.savez_compressed(cache/(p+'.npz'),X=x,y=y,family=f,day=d)
    audit={'schema':'sentinel.cic.csv-first.v1','feature_names':NAMES,'families':FAMILIES,'members':summaries,'source_receipts':RECEIPTS,'partitions':{}}
    vectors={}
    for p in parts:
        a=np.load(cache/(p+'.npz'));x=a['X'];y=a['y'];key=x.copy().view(np.dtype((np.void,x.dtype.itemsize*9))).ravel();u,idx,inv,counts=np.unique(key,return_index=True,return_inverse=True,return_counts=True)
        pos=np.bincount(inv,weights=y);conflicts=int(np.sum((pos>0)&(pos<counts)))
        vectors[p]=u
        audit['partitions'][p]=dict(rows=len(y),benign=int(sum(y==0)),malicious=int(sum(y==1)),families=dict(collections.Counter(FAMILIES[i] for i in a['family'])),unique_vectors=len(u),duplicate_extra=len(y)-len(u),conflicting_vector_groups=conflicts,sha256=hashlib.sha256((cache/(p+'.npz')).read_bytes()).hexdigest())
    audit['cross_partition_equal_patterns']={a+'-'+b:int(len(np.intersect1d(vectors[a],vectors[b]))) for a,b in [('train','validation'),('train','test'),('validation','test')]}
    (cache/'DATA_AUDIT.json').write_text(json.dumps(audit,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);p.add_argument('--reuse',type=Path,required=True);p.add_argument('--binary',type=Path,required=True);a=p.parse_args();prepare(a.cache,a.reuse,a.binary.resolve())
