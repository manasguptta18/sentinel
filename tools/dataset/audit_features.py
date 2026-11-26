"""Post-evaluation descriptive shortcut audit; never fits or selects a model."""
import argparse
from collections import Counter,defaultdict
import csv
import json
from pathlib import Path

from common import sha256,write_json


def audit(dataset,protocol_path,output):
    if Path(output).exists():raise ValueError('audit output must be new')
    protocol=json.loads(Path(protocol_path).read_text())
    if sha256(dataset)!=protocol['dataset_sha256']:raise ValueError('dataset changed')
    counts=defaultdict(Counter);examples=defaultdict(Counter)
    with open(dataset) as source:
        for row in csv.DictReader(source):
            group=protocol['components'][row['session']];key=(protocol['assignments'][row['session']],group,row['label'])
            counts[key]['windows']+=1;counts[key]['TCP' if row['protocol']=='6' else 'UDP']+=1
            examples[key][(row['protocol'],row['packets'],row['ip_bytes'],row['minor_direction_fraction'])]+=1
    result={'schema':'sentinel.shortcut-audit.v1','dataset_sha256':sha256(dataset),
            'purpose':'post-evaluation descriptive analysis only; no model or threshold changes',
            'groups':[{'partition':p,'group':g,'label':label,**c,
                       'top_eco_vectors':[{'vector':list(v),'windows':n} for v,n in examples[(p,g,label)].most_common(4)]}
                      for (p,g,label),c in sorted(counts.items())]}
    write_json(output,result);return result


def main():
    p=argparse.ArgumentParser()
    for name in ('dataset','protocol','output'):p.add_argument('--'+name,required=True)
    a=p.parse_args();audit(a.dataset,a.protocol,a.output)


if __name__=='__main__':main()
