import json,csv,struct,collections,hashlib
from ranges import ROOT
j=json.loads((ROOT/'pilot-results.json').read_text());wanted={x['csv_ordinal']:x for x in j['witnesses']};rows={};duplicate_header_mismatches=0
names=['duration_s','packets','payload_bytes','payload_max','payload_mean','mean_gap_s','minority_packet_fraction','payload_bytes_per_s','packets_per_s']
with (ROOT/'Tuesday-labels.csv').open() as stream:
 head=[s.strip() for s in next(csv.reader([stream.readline()]))];dup=[i for i,x in enumerate(head) if x=='Fwd Header Length']
 for ordinal,line in enumerate(stream,1):
  v=next(csv.reader([line]));duplicate_header_mismatches+=v[dup[0]]!=v[dup[1]]
  if ordinal in wanted:rows[ordinal]=dict(zip(head,v))
assert duplicate_header_mismatches==0
out=[]
for ordinal,w in wanted.items():
 row=rows[ordinal];nf=int(row['Total Fwd Packets']);nb=int(row['Total Backward Packets']);N=nf+nb;S=int(row['Total Length of Fwd Packets'])+int(row['Total Length of Bwd Packets']);D=int(row['Flow Duration'])/1e6
 v={'duration_s':D,'packets':N,'payload_bytes':S,'payload_max':max(float(row['Fwd Packet Length Max']),float(row['Bwd Packet Length Max'])),'payload_mean':S/N,'mean_gap_s':D/(N-1),'minority_packet_fraction':min(nf,nb)/N,'payload_bytes_per_s':S/D,'packets_per_s':N/D}
 assert all(struct.pack('<d',v[name])==struct.pack('<d',w['candidate_features_from_packets'][name]) for name in names)
 out.append({'csv_ordinal':ordinal,'label':w['label'],'raw_row_sha256':w['csv_row_sha256'],'packet_offsets':w['original_packet_offsets'],'features':{name:v[name] for name in names},'binary64_parity':True})
result={'scope':'Independent packet aggregates vs explicit CSV-derived nine-feature adapter;not equality to rounded/buggy original columns or production implementation','segments':len(out),'label_counts':dict(collections.Counter(x['label'] for x in out)),'feature_order':names,'binary64_mismatches':0,'comparisons':len(out)*len(names),'full_table_duplicate_header_disagreements':duplicate_header_mismatches,'witnesses':out,'examples':[]}
for label in ['BENIGN','FTP-Patator']:
 x=next(x for x in out if x['label']==label);r=rows[x['csv_ordinal']];w=wanted[x['csv_ordinal']];result['examples'].append({'csv_ordinal':x['csv_ordinal'],'label':label,'published_columns':{k:r[k] for k in ['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets','Flow Bytes/s','Flow Packets/s','Flow IAT Mean','SYN Flag Count','PSH Flag Count']},'packet_summary':w['summary'],'features':x['features']})
(ROOT/'nine-feature-parity.json').write_text(json.dumps(result,indent=2)+'\n');print('Independent nine-feature parity',len(out)*len(names),'/',len(out)*len(names));print(json.dumps(result['examples'],indent=2))
