"""Bounded CSV internal arithmetic audit;does NOT establish packet parity."""
import argparse,csv,hashlib,io,json,math
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prefix',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args();ROOT=args.output;ROOT.mkdir(parents=True,exist_ok=True)
REL=1e-7
ABS=1e-9
with args.prefix.open('rb') as source:b=source.read(65537)
assert 0<len(b)<=65536,'This bounded audit accepts at most64KiB'
end=b.rfind(b'\n')+1;lines=b[:end].splitlines(keepends=True);table=list(csv.reader(io.StringIO(b[:end].decode('utf-8-sig'))));header=[s.strip() for s in table.pop(0)]
assert len(header)==79 and all(len(row)==79 for row in table)
indices={k:[i for i,v in enumerate(header) if v==k] for k in set(header)}
def val(row,name,occurrence=0):return float(row[indices[name][occurrence]])
def close(a,c):return math.isfinite(a) and math.isfinite(c) and math.isclose(a,c,rel_tol=REL,abs_tol=ABS)
checks={};quarantine=[];examples=[];detail=[]
def check(name,expected,actual,ordinal):
 s=checks.setdefault(name,{'compared':0,'matches':0,'mismatches':0,'mismatch_rows':[]});s['compared']+=1;s['matches' if close(expected,actual) else 'mismatches']+=1
 if not close(expected,actual):s['mismatch_rows'].append(ordinal)
for ordinal,row in enumerate(table,1):
 D=val(row,'Flow Duration');nf=val(row,'Total Fwd Packets');nb=val(row,'Total Backward Packets');n=nf+nb;sf=val(row,'Total Length of Fwd Packets');sb=val(row,'Total Length of Bwd Packets');S=sf+sb
 item={'csv_data_row_ordinal':ordinal,'source_row_sha256':hashlib.sha256(lines[ordinal]).hexdigest(),'duration_us':D,'packets':n,'payload_total_csv_basis':S,'label':row[indices['Label'][0]]}
 if D<=0 or n<=1 or not all(math.isfinite(val(row,k)) for k in ['Flow Bytes/s','Flow Packets/s']):quarantine.append({'row':ordinal,'reason':'nonpositive_duration_or_nonfinite_rate','duration_us':D,'packets':n,'stored_bytes_per_second':row[indices['Flow Bytes/s'][0]],'stored_packets_per_second':row[indices['Flow Packets/s'][0]]})
 else:
  check('payload_bytes_per_second',S*1e6/D,val(row,'Flow Bytes/s'),ordinal);check('packets_per_second',n*1e6/D,val(row,'Flow Packets/s'),ordinal)
 if n>1:check('mean_IAT_us',D/(n-1),val(row,'Flow IAT Mean'),ordinal)
 populated=[(val(row,'Fwd Packet Length Min'),val(row,'Fwd Packet Length Max'))] if nf else []
 if nb:populated.append((val(row,'Bwd Packet Length Min'),val(row,'Bwd Packet Length Max')))
 check('payload_min_from_populated_directions',min(v[0] for v in populated),val(row,'Min Packet Length'),ordinal);check('payload_max_from_populated_directions',max(v[1] for v in populated),val(row,'Max Packet Length'),ordinal)
 check('global_mean_vs_true_S_over_N',S/n,val(row,'Packet Length Mean'),ordinal)
 check('average_size_vs_true_S_over_N',S/n,val(row,'Average Packet Size'),ordinal)
 check('duplicated_Fwd_Header_Length',val(row,'Fwd Header Length',0),val(row,'Fwd Header Length',1),ordinal)
 check('derived_total_from_directional_means',nf*val(row,'Fwd Packet Length Mean')+nb*val(row,'Bwd Packet Length Mean'),S,ordinal)
 if ordinal in [1,9,56]:
  item.update({'published_bytes_per_s':row[indices['Flow Bytes/s'][0]],'recomputed_bytes_per_s':S*1e6/D if D>0 else None,'published_packets_per_s':row[indices['Flow Packets/s'][0]],'recomputed_packets_per_s':n*1e6/D if D>0 else None,'published_mean_IAT_us':val(row,'Flow IAT Mean'),'recomputed_mean_IAT_us':D/(n-1),'published_Packet_Length_Mean':val(row,'Packet Length Mean'),'true_payload_mean_S_over_N':S/n,'published_Average_Packet_Size':val(row,'Average Packet Size')});examples.append(item)
 detail.append(item)
result={'scope':'CSV-only arithmetic,not independent packet recomputation;source prefix is a third-party mirrored original-style ML CSV','source_prefix_bytes':len(b),'source_prefix_sha256':hashlib.sha256(b).hexdigest(),'complete_data_rows':len(table),'partial_trailing_bytes_excluded':len(b)-end,'columns':len(header),'duplicate_normalized_headers':{k:v for k,v in indices.items() if len(v)>1},'labels':{'BENIGN':sum(x['label']=='BENIGN' for x in detail)},'positive_duration_finite_rate_rows':len(table)-len(quarantine),'numeric_rate_quarantine':quarantine,'all_rows_excluded_from_packet_parity':len(table),'packet_rows_compared':0,'paired_rows_verified':0,'tolerance':{'relative':REL,'absolute':ABS},'checks':checks,'actual_csv_examples':examples}
(ROOT/'csv-arithmetic.json').write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');(ROOT/'sample-row-provenance.json').write_text(json.dumps(detail,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ['actual_csv_examples','numeric_rate_quarantine']},indent=2));print('Quarantined CSV rows:',[x['row'] for x in quarantine])
