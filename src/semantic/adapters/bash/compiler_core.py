# SPDX-License-Identifier: MIT
"""Target-only native heap compiler. Never persist its output as portable state."""
import struct
from .encoding import decoded
from .profile import facts
class Plan:
 def __init__(self,proc):
  self.proc=proc;self.objects=proc['objects'];self.layout=facts()['layouts'];self.ids={};self.records=[];self.relocations=[];self.globals=[]
 def field(self,typ,name):return next(f for f in self.layout[typ]['fields'] if f['name']==name)
 def add(self,ref):
  if ref is None:return None
  if ref in self.ids:return self.ids[ref]
  obj=self.objects[ref];kind=obj['kind'];idx=len(self.records);self.ids[ref]=idx;self.records.append(None)
  if kind=='bytes':raw=bytearray(decoded(obj['storage']));raw.extend(bytes(obj['capacity']-len(raw)))
  elif kind=='history_entries':
   size=max(obj['length']+1,self.proc['history']['scalars']['history_size']);raw=bytearray(size*8)
   for i,item in enumerate(obj['items']):self.ptr(idx,i*8,item)
  elif kind in ('history_entry','undo'):
   typ='HIST_ENTRY' if kind=='history_entry' else 'UNDO_LIST';raw=bytearray(self.layout[typ]['size'])
   if kind=='history_entry':fields={'line':obj['line'],'timestamp':obj['timestamp'],'data':obj['undo']}
   else:fields={'what':obj['code'],'start':obj['start'],'end':obj['end'],'text':obj['text'],'next':obj['next']}
   for name,value in fields.items():
    f=self.field(typ,name);off=f['bitpos']//8
    if f['type_code']==1:self.ptr(idx,off,value)
    else:raw[off:off+f['size']]=(value&((1<<(8*f['size']))-1)).to_bytes(f['size'],'little')
  else:raise ValueError('Unsupported target object kind '+kind)
  self.records[idx]=raw;return idx
 def ptr(self,idx,offset,ref):
  target=self.add(ref)
  if target is not None:self.relocations.append([idx,offset,target])
 def global_pointer(self,name,ref):self.globals.append({'name':name,'kind':'pointer','object':self.add(ref)})
 def scalar(self,name,value):self.globals.append({'name':name,'kind':'integer','value':value})
 def build(self):
  hist=self.proc['history'];rl=self.proc['readline']
  if rl['scalars']['rl_done']!=0:raise ValueError('Pilot requires source at unfinished prompt, never replay accepted Nano command')
  self.global_pointer('the_history',hist['entries'])
  # Readline 8.3 advances a window inside a separate allocation root.
  self.global_pointer('real_history',hist['entries'])
  self.scalar('max_input_history',hist['scalars']['history_max_entries'])
  for k in ['length','base','offset']:self.scalar('history_'+k,hist[k])
  for k,v in hist['scalars'].items():self.scalar(k,v)
  self.scalar('real_history_size',hist['scalars']['history_size'])
  for name,ref in [('rl_line_buffer',rl['line_buffer']),('rl_undo_list',rl['undo']),('_rl_saved_line_for_history',rl['saved_history_line'])]:self.global_pointer(name,ref)
  for k in ['rl_point','rl_end','rl_mark','rl_line_buffer_len','_rl_history_saved_point','_rl_history_preserve_point']:self.scalar(k,rl['scalars'][k])
  return self

class FullPlan(Plan):
 def __init__(self,proc):
  super().__init__(proc);self.externals={};self.adaptations=[];self.staged_globals=[]
 def external(self,ref):
  obj=self.objects[ref];assert obj['kind']=='function';self.externals[ref]={'module':obj['module'],'symbols':obj['symbols']};return {'external':ref}
 def ptr(self,idx,offset,ref):
  if ref is None:return
  obj=self.objects[ref]
  target=self.external(ref) if obj['kind']=='function' else self.add(ref)
  self.relocations.append([idx,offset,target])
 def raw_field(self,idx,raw,typ,name,value):
  f=self.field(typ,name);off=f['bitpos']//8;size=f['size'];assert f['bitsize']==0
  if f['type_code']==1:self.ptr(idx,off,value)
  elif f['type_code']==2:
   data=decoded(value);assert len(data)==size;raw[off:off+size]=data
  else:
   assert isinstance(value,int),(typ,name,type(value));raw[off:off+size]=(value&((1<<(size*8))-1)).to_bytes(size,'little')
 def synthetic(self,name,size):
  key='synthetic:'+name
  if key in self.ids:return self.ids[key]
  idx=len(self.records);self.ids[key]=idx;self.records.append(bytearray(size));return idx
 def add(self,ref):
  if ref is None:return None
  if ref in self.ids:return self.ids[ref]
  obj=self.objects[ref];kind=obj['kind']
  if kind=='function':return self.external(ref)
  if kind in ('bytes','history_entries','history_entry','undo'):return super().add(ref)
  idx=len(self.records);self.ids[ref]=idx;self.records.append(None)
  if 'source_type'in obj:
   typ=obj['source_type'];fields=obj['fields'];target=self.layout[typ];raw=bytearray(target['size']);source_fields=set(fields);target_fields={f['name'] for f in target['fields']}
   removed=source_fields-target_fields;added=target_fields-source_fields
   if removed:
    assert typ=='ARRAY' and removed=={'type'} and fields['type']==0
    self.adaptations.append({'object':ref,'field':'ARRAY.type','action':'validated obsolete source field is zero'})
   for f in target['fields']:
    name=f['name']
    if name in fields:self.raw_field(idx,raw,typ,name,fields[name])
    else:
     assert (typ,name) in [('PROCESS','flags'),('struct pipeline_saver','already_making_children')]
     self.adaptations.append({'object':ref,'field':typ+'.'+name,'action':'zero initialized; activation requires runtime reconciliation'})
  elif kind=='hash_table':
   raw=bytearray(self.layout['HASH_TABLE']['size']);count=obj['nbuckets'];buckets=self.synthetic(ref+'/buckets',count*8)
   for i,item in enumerate(obj['buckets']):self.ptr(buckets,i*8,item)
   self.relocations.append([idx,self.field('HASH_TABLE','bucket_array')['bitpos']//8,buckets])
   self.raw_field(idx,raw,'HASH_TABLE','nbuckets',count);self.raw_field(idx,raw,'HASH_TABLE','nentries',obj['nentries'])
  elif kind=='hash_bucket':
   raw=bytearray(self.layout['BUCKET_CONTENTS']['size'])
   for name in ['key','khash','times_found','data','next']:self.raw_field(idx,raw,'BUCKET_CONTENTS',name,obj[name])
  elif kind=='command':
   raw=bytearray(self.layout['COMMAND']['size'])
   for name,key in [('type','command_type'),('flags','flags'),('line','line'),('redirects','redirects')]:self.raw_field(idx,raw,'COMMAND',name,obj[key])
   self.ptr(idx,self.field('COMMAND','value')['bitpos']//8,obj['body'])
  elif kind=='redirect':
   raw=bytearray(self.layout['REDIRECT']['size'])
   for name in ['rflags','flags','instruction','here_doc_eof','next']:self.raw_field(idx,raw,'REDIRECT',name,obj[name])
   for name in ['redirector','redirectee']:
    off=self.field('REDIRECT',name)['bitpos']//8;union=obj[name]
    if union['kind']=='word':self.ptr(idx,off,union['value'])
    else:struct.pack_into('<i',raw,off,union['value'])
  elif kind=='keymap':
   typ='KEYMAP_ENTRY';stride=self.layout[typ]['size'];raw=bytearray(257*stride)
   for i,entry in enumerate(obj['entries']):
    typfield=self.field(typ,'type');raw[i*stride+typfield['bitpos']//8]=entry['type'];self.ptr(idx,i*stride+self.field(typ,'function')['bitpos']//8,entry['binding'])
  elif kind=='search_context':
   typ='_rl_search_cxt';raw=bytearray(self.layout[typ]['size'])
   for f in self.layout[typ]['fields']:
    name=f['name'];self.raw_field(idx,raw,typ,name,obj['scalars'][name] if name in obj['scalars'] else obj[name])
  elif 'items'in obj:
   capacity=obj['length']+int(obj.get('null_terminated',False))
   if kind=='kill_ring':capacity=max(capacity,self.proc['readline']['kill_ring']['max_length'])
   elif kind=='directory_stack':capacity=max(capacity,self.proc['shell_graph']['directory_stack']['capacity'])
   raw=bytearray(max(1,capacity*8))
   for i,item in enumerate(obj['items']):self.ptr(idx,i*8,item)
  else:raise ValueError('Unsupported exported kind '+kind)
  self.records[idx]=raw;return idx
 def stage_roots(self):
  def ptr(name,ref,group):self.staged_globals.append({'name':name,'kind':'pointer','object':self.add(ref),'group':group,'activate':False})
  def integer(name,value,group):self.staged_globals.append({'name':name,'kind':'integer','value':value,'group':group,'activate':False})
  def embedded(name,idx,group):self.staged_globals.append({'name':name,'kind':'embedded_object','object':idx,'group':group,'activate':False})
  hist=self.proc['history'];rl=self.proc['readline'];graph=self.proc['shell_graph'];jobs=graph['jobs']
  for name in ['the_history','real_history']:ptr(name,hist['entries'],'history')
  for key in ['length','base','offset']:integer('history_'+key,hist[key],'history')
  for name,value in hist['scalars'].items():integer(name,value,'history')
  integer('real_history_size',hist['scalars']['history_size'],'history');integer('max_input_history',hist['scalars']['history_max_entries'],'history')
  for name,ref in [('rl_line_buffer',rl['line_buffer']),('rl_undo_list',rl['undo']),('_rl_saved_line_for_history',rl['saved_history_line'])]:ptr(name,ref,'readline_line_requires_continuation')
  for name,value in rl['scalars'].items():integer(name,value,'readline_scalars_requires_continuation')
  for name,value in rl['search_scalars'].items():integer(name,value,'readline_search_memory_requires_version_mapping')
  for key in ['strings','functions','keymaps']:
   for name,ref in rl[key].items():ptr(name,ref,'readline_'+key)
  for name,ref in rl['search_contexts'].items():ptr(name,ref,'inactive_source_search_residue_do_not_activate')
  ptr('_rl_kscxt',rl['key_sequence_context'],'readline_key_sequence_requires_continuation')
  ptr('rl_kill_ring',rl['kill_ring']['entries'],'readline_kill_ring');integer('rl_kill_ring_length',rl['kill_ring']['length'],'readline_kill_ring');integer('rl_kill_index',rl['kill_ring']['index'],'readline_kill_ring')
  for name,ref in graph['variable_contexts'].items():ptr(name,ref,'variables_requires_special_backing_globals')
  for name,ref in graph['tables'].items():ptr(name,ref,'shell_tables')
  embedded('dollar_vars',self.add(graph['positional_parameters']['first_ten']),'positional_parameters');ptr('rest_of_args',graph['positional_parameters']['rest'],'positional_parameters');integer('posparam_count',graph['positional_parameters']['count'],'positional_parameters')
  ptr('pushd_directory_list',graph['directory_stack']['entries'],'directory_stack');integer('directory_list_offset',graph['directory_stack']['count'],'directory_stack');integer('directory_list_size',graph['directory_stack']['capacity'],'directory_stack')
  idx=self.synthetic('jobstats',self.layout['struct jobstats']['size']);raw=self.records[idx]
  for field in self.layout['struct jobstats']['fields']:self.raw_field(idx,raw,'struct jobstats',field['name'],jobs[field['name']])
  embedded('js',idx,'jobs_requires_pid_mapping');ptr('jobs',jobs['slots'],'jobs_requires_pid_mapping');ptr('the_pipeline',jobs['pipeline'],'jobs_requires_pid_mapping');ptr('saved_pipeline',jobs['saved_pipeline'],'jobs_requires_pid_mapping')
  for name,value in jobs['scalars'].items():integer(name,value,'jobs_process_and_tty_identity_requires_mapping')
  cache=jobs['background_pid_cache'];idx=self.synthetic('bgpids',self.layout['struct bgpids']['size']);raw=self.records[idx]
  for name in ['head','nalloc','npid']:self.raw_field(idx,raw,'struct bgpids',name,cache[name])
  if cache['nalloc']:
   stride=self.layout['struct pidstat']['size'];storage=self.synthetic('background_pid_slots',stride*cache['nalloc']);array=self.records[storage]
   for index,entry in enumerate(cache['slots']):
    record=bytearray(stride)
    for field in self.layout['struct pidstat']['fields']:self.raw_field(storage,record,'struct pidstat',field['name'],entry[field['name']])
    array[index*stride:(index+1)*stride]=record
   self.relocations.append([idx,self.field('struct bgpids','storage')['bitpos']//8,storage])
  embedded('bgpids',idx,'background_pid_cache_requires_pid_mapping')
  for name,value in self.proc['shell_scalars'].items():integer(name,value,'shell_execution_requires_continuation')
  for name,ref in self.proc['shell_builtin_functions'].items():ptr(name,ref,'shell_builtin_continuation')
 def build(self,heap_only=False):
  if not heap_only:super().build()
  for ref in self.objects:self.add(ref)
  self.stage_roots()
  return self
