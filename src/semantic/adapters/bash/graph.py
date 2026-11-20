# SPDX-License-Identifier: MIT
"""Typed Bash/Readline graph reader, derived from the validated migration reader.

This module contains original Python code and ABI facts; no GNU program code.
Version dispatch, live ownership and portable validation are in adapter.py.
"""
import collections
import struct
from .encoding import encoded, decoded, digest
MAX_STRING=16*1024*1024

class Exporter:
 def __init__(self,pid,mem,bias,symbols,functions,layouts):
  self.pid,self.mem,self.bias=pid,mem,bias;self.symbols,self.functions=symbols,functions;self.layouts=layouts
  self.objects={};self.by_pointer={};self.active=set();self.serial=collections.Counter();self.notes=[]
 def sym(self,name):
  values=self.symbols.get(name,set())
  if len(values)!=1:raise ValueError('Missing/ambiguous source object symbol: '+name)
  rva,size=next(iter(values));return self.bias+rva,size
 def scalar(self,name):
  addr,size=self.sym(name)
  if size not in (1,2,4,8):raise ValueError('Unexpected scalar size for '+name)
  return int.from_bytes(self.mem.read(addr,size),'little',signed=size!=1)
 def pointer(self,name):
  addr,size=self.sym(name)
  if size!=8:raise ValueError('Unexpected pointer size for '+name)
  return struct.unpack('<Q',self.mem.read(addr,8))[0]
 def field(self,addr,typ,name):
  layout=self.layouts[typ];f=next(f for f in layout['fields'] if f['name']==name)
  if f['bitsize'] or f['bitpos']%8:raise ValueError('Unsupported DWARF bitfield')
  data=self.mem.read(addr+f['bitpos']//8,f['size'])
  if f['type_code']==2:return data # GDB TYPE_CODE_ARRAY
  return int.from_bytes(data,'little',signed=f['type_code']!=1 and not f.get('base_type',f['type']).startswith('unsigned') and f['size']!=1)
 def new(self,kind,ptr):
  key=(kind,ptr)
  if key in self.by_pointer:return self.by_pointer[key],False
  self.serial[kind]+=1;oid=f'process:{self.pid}/{kind}:{self.serial[kind]}'
  self.by_pointer[key]=oid;self.objects[oid]={'kind':kind};return oid,True
 def cstring_data(self,ptr):
  if not ptr:return None
  data=bytearray()
  while len(data)<MAX_STRING:
   size=min(4096-(ptr+len(data))%4096,MAX_STRING-len(data));block=self.mem.read(ptr+len(data),size)
   zero=block.find(b'\0')
   if zero>=0:return bytes(data)+block[:zero]
   data.extend(block)
  raise ValueError('Oversized/nonterminated source string')
 def string(self,ptr,capacity=None,extent=None):
  if not ptr:
   if capacity not in (None,0):raise ValueError('NULL buffer with nonzero capacity')
   return None
  text=self.cstring_data(ptr)
  needed=len(text)+1
  if extent is not None:
   if not 0<=extent<=MAX_STRING:raise ValueError('Invalid declared byte extent')
   needed=max(needed,extent)
  if capacity is not None:
   if not needed<=capacity<=MAX_STRING:raise ValueError('Invalid source buffer capacity')
   needed=max(needed,capacity)
  oid,new=self.new('bytes',ptr);obj=self.objects[oid]
  if new or obj['storage']['byte_count']<needed:
   obj.update(storage=encoded(self.mem.read(ptr,needed)),cstring_length=len(text),capacity_known=capacity is not None or obj.get('capacity_known',False))
  elif capacity is not None:obj['capacity_known']=True
  return oid
 def function(self,ptr):
  if not ptr:return None
  names=self.functions.get(ptr-self.bias)
  if not names:raise ValueError('Unresolved source function pointer; refusing lossy export')
  oid,new=self.new('function',ptr)
  if new:self.objects[oid].update(source_symbols=sorted(names),target_binding='resolve_semantic_equivalent_in_target_build')
  return oid
 def undo(self, ptr):
  first = None
  previous = None
  visited = set()
  while ptr:
   if ptr in visited:
    raise ValueError('Cycle in undo chain')
   visited.add(ptr)
   oid, fresh = self.new('undo', ptr)
   if first is None:
    first = oid
   if previous is not None:
    previous['next'] = oid
   if not fresh:
    break  # A history entry may share a previously exported suffix.
   if self.serial['undo'] > 100000:
    raise ValueError('Oversized undo graph')
   def field(name):
    return self.field(ptr, 'UNDO_LIST', name)
   code, start, end = field('what'), field('start'), field('end')
   if code not in (0, 1, 2, 3) or not -1 <= start <= 10**9 or not -1 <= end <= 10**9:
    raise ValueError('Invalid undo scalar')
   previous = self.objects[oid]
   previous.update(code=code, start=start, end=end, text=self.string(field('text')), next=None)
   ptr = field('next')
  return first
 def history_entry(self,ptr):
  if not ptr:return None
  oid,new=self.new('history_entry',ptr)
  if new:
   line=self.string(self.field(ptr,'HIST_ENTRY','line'))
   if line is None:raise ValueError('History entry has NULL line')
   self.objects[oid].update(line=line,timestamp=self.string(self.field(ptr,'HIST_ENTRY','timestamp')),undo=self.undo(self.field(ptr,'HIST_ENTRY','data')))
  return oid
 def vector(self,ptr,length,handler,kind,terminated=False):
  if not 0<=length<=1000001:raise ValueError('Invalid pointer vector length')
  if not ptr:
   if length:raise ValueError('NULL nonempty vector')
   return None
  oid,new=self.new(kind,ptr)
  if new:
   pointers=struct.unpack('<%dQ'%(length+int(terminated)),self.mem.read(ptr,(length+int(terminated))*8))
   if terminated and pointers[-1]!=0:raise ValueError('Pointer vector terminator absent')
   self.objects[oid].update(length=length,null_terminated=terminated,items=[handler(p) for p in pointers[:length]])
  elif self.objects[oid]['length']!=length:raise ValueError('Aliased vector has inconsistent length')
  return oid
 def keymap(self,ptr):
  if not ptr:return None
  oid,new=self.new('keymap',ptr)
  if not new:return oid
  if self.serial['keymap']>1000:raise ValueError('Oversized keymap graph')
  size=self.layouts['KEYMAP_ENTRY']['size'];entries=[]
  self.objects[oid]['entries']=entries
  for index in range(257):
   address=ptr+index*size;kind=self.field(address,'KEYMAP_ENTRY','type');value=self.field(address,'KEYMAP_ENTRY','function')
   if kind==0:binding=self.function(value)
   elif kind==1:binding=self.keymap(value)
   elif kind==2:binding=self.string(value)
   else:raise ValueError('Unknown keymap entry type')
   entries.append({'type':kind,'binding':binding})
  return oid
 def search(self,ptr):
  if not ptr:return None
  oid,new=self.new('search_context',ptr)
  if not new:return oid
  typ='_rl_search_cxt';obj=self.objects[oid]
  ints=['type','sflags','search_string_index','search_string_size','hlen','hindex','save_point','save_mark','save_line','last_found_line','history_pos','direction','prevc','lastc','sline_len','sline_index']
  obj['scalars']={name:self.field(ptr,typ,name) for name in ints}
  scalars=obj['scalars']
  if scalars['type'] not in (1,2,3) or not 0<=scalars['hlen']<=1000001:raise ValueError('Invalid search context type/size')
  cap=scalars['search_string_size'];p=self.field(ptr,typ,'search_string')
  obj['search_string']=self.string(p,cap if p else None)
  obj['lines']=self.vector(self.field(ptr,typ,'lines'),scalars['hlen'],self.string,'search_lines')
  for name in ['allocated_line','prev_line_found','search_terminators']:obj[name]=self.string(self.field(ptr,typ,name))
  obj['sline']=self.string(self.field(ptr,typ,'sline'),extent=scalars['sline_len']+1 if self.field(ptr,typ,'sline') else None)
  obj['save_undo_list']=self.undo(self.field(ptr,typ,'save_undo_list'))
  for name in ['keymap','okeymap']:obj[name]=self.keymap(self.field(ptr,typ,name))
  for name in ['mb','pmb']:obj[name]=encoded(self.field(ptr,typ,name))
  obj['observed_fields_sha256']=digest(json.dumps(obj,sort_keys=True,separators=(',',':')).encode())
  return oid
 def export(self):
  length=self.scalar('history_length');base=self.scalar('history_base');offset=self.scalar('history_offset')
  if not 0<=length<=1000000 or not 0<=offset<=length:raise ValueError('Invalid history metadata')
  history={'length':length,'base':base,'offset':offset,'entries':self.vector(self.pointer('the_history'),length,self.history_entry,'history_entries',True)}
  history['scalars']={name:self.scalar(name) for name in ['history_max_entries','history_size','history_stifled','history_lines_this_session','history_lines_in_file','history_lines_read_from_file','history_lines_written_to_file','history_write_timestamps','history_multiline_entries','history_expansion_char','history_subst_char','history_comment_char']}
  readline={'scalars':{name:self.scalar(name) for name in ['rl_point','rl_end','rl_mark','rl_done','rl_readline_state','rl_line_buffer_len','rl_editing_mode','rl_insert_mode','rl_pending_input','rl_key_sequence_length','_rl_executing_keyseq_size','rl_executing_key','_rl_history_saved_point','_rl_history_preserve_point']}}
  readline['line_buffer']=self.string(self.pointer('rl_line_buffer'),readline['scalars']['rl_line_buffer_len'])
  readline['undo']=self.undo(self.pointer('rl_undo_list'))
  readline['saved_history_line']=self.history_entry(self.pointer('_rl_saved_line_for_history'))
  readline['strings']={name:self.string(self.pointer(name)) for name in ['rl_prompt','rl_display_prompt','rl_readline_name','rl_terminal_name','rl_executing_macro','rl_executing_keyseq','last_isearch_string','noninc_search_string','history_search_string']}
  seq=self.pointer('rl_executing_keyseq')
  readline['strings']['rl_executing_keyseq']=self.string(seq,readline['scalars']['_rl_executing_keyseq_size'] if seq else None)
  readline['functions']={name:self.function(self.pointer(name)) for name in ['rl_last_func','rl_startup_hook','rl_pre_input_hook','rl_event_hook','rl_signal_event_hook','rl_input_available_hook','rl_getc_function','rl_redisplay_function','rl_completion_entry_function','rl_attempted_completion_function']}
  readline['keymaps']={name:self.keymap(self.pointer(name)) for name in ['_rl_keymap','rl_executing_keymap','rl_binding_keymap']}
  readline['search_contexts']={name:self.search(self.pointer(name)) for name in ['_rl_iscxt','_rl_nscxt']}
  if self.pointer('_rl_kscxt'):raise ValueError('Nonempty key sequence context not yet implemented')
  readline['key_sequence_context']=None
  readline['search_scalars']={name:self.scalar(name) for name in ['last_isearch_string_len','noninc_history_pos','history_string_size','history_search_len','history_search_pos','rl_history_search_pos'] if name in self.symbols}
  kill_len=self.scalar('rl_kill_ring_length')
  readline['kill_ring']={'length':kill_len,'index':self.scalar('rl_kill_index'),'max_length':10,'max_length_provenance':'Exact source DEFAULT_MAX_KILLS; rl_set_retained_kills is a verified no-op','entries':self.vector(self.pointer('rl_kill_ring'),kill_len,self.string,'kill_ring')}
  scalar_names=['interactive','interactive_shell','login_shell','shell_initialized','reading_shell_script','executing','executing_builtin','executing_command_builtin','executing_list','variable_context','sourcelevel','sourcenest','evalnest','funcnest','subshell_environment','subshell_level','loop_level','breaking','continuing','running_trap','parse_and_execute_level','indirection_level','return_catch_flag','need_here_doc','parser_state','interrupt_state','terminating_signal','last_command_exit_value','last_command_exit_signal']
  # Bash5.3 removed the old executing_list storage; it is not a native field.
  scalars={name:self.scalar(name) for name in scalar_names if name!='executing_list'}
  return {'source_namespace_pid':self.pid,'history':history,'readline':readline,'shell_scalars':scalars,'shell_builtin_functions':{name:self.function(self.pointer(name)) for name in ['this_shell_builtin','last_shell_builtin']},'objects':self.objects}


"""DWARF-typed Bash variables, functions/AST, aliases, completion and job graphs.

Only source objects are decoded; no source expression is evaluated or executed.
"""



class ShellExporter(Exporter):
 def record(self,ptr,typ,kind,handlers=None):
  if not ptr:return None
  oid,new=self.new(kind,ptr)
  if not new:
   if self.objects[oid].get('source_type')!=typ:raise ValueError('Incompatible source type alias')
   return oid
  if len(self.objects)>500000:raise ValueError('Source object graph exceeds bound')
  obj=self.objects[oid];obj.update(source_type=typ,fields={});handlers=handlers or {}
  for field in self.layouts[typ]['fields']:
   name=field['name'];value=self.field(ptr,typ,name)
   if name in handlers:obj['fields'][name]=handlers[name](value)
   elif field['type_code'] in (8,5,21):obj['fields'][name]=value
   elif field['type_code']==2:obj['fields'][name]=encoded(value)
   else:raise ValueError('Unimplemented pointer/union field '+typ+'.'+str(name))
  return oid
 def variable(self,ptr):
  if not ptr:return None
  attr=self.field(ptr,'SHELL_VAR','attributes')
  if attr&8:handler=self.command;value_type='command_ast'
  elif attr&0x40:handler=lambda p:self.table(p,'string');value_type='associative_array'
  elif attr&4:handler=self.array;value_type='indexed_array'
  else:handler=self.string;value_type='string'
  oid=self.record(ptr,'SHELL_VAR','shell_variable',{'name':self.string,'value':handler,'exportstr':self.string,'dynamic_value':self.function,'assign_func':self.function})
  self.objects[oid]['value_type']=value_type
  return oid
 def context(self,ptr):
  return self.record(ptr,'VAR_CONTEXT','variable_context',{'name':self.string,'up':self.context,'down':self.context,'table':lambda p:self.table(p,'variable')})
 def value_handler(self,kind):
  return {'variable':self.variable,'string':self.string,'alias':self.alias,'path':self.hashed_path,'function_def':self.function_def,'compspec':self.compspec}[kind]
 def table(self,ptr,value_type):
  if not ptr:return None
  oid,new=self.new('hash_table',ptr)
  if not new:
   if self.objects[oid]['value_type']!=value_type:raise ValueError('Hash table type alias mismatch')
   return oid
  count=self.field(ptr,'HASH_TABLE','nbuckets');entries=self.field(ptr,'HASH_TABLE','nentries');array=self.field(ptr,'HASH_TABLE','bucket_array')
  if not 0<count<=1048576 or not 0<=entries<=1000000:raise ValueError('Invalid hash table dimensions')
  self.objects[oid].update(value_type=value_type,nbuckets=count,nentries=entries,buckets=[])
  heads=struct.unpack('<%dQ'%count,self.mem.read(array,count*8))
  self.objects[oid]['buckets']=[self.bucket(p,value_type) for p in heads]
  return oid
 def bucket(self,ptr,value_type):
  if not ptr:return None
  oid,new=self.new('hash_bucket',ptr)
  if not new:
   if self.objects[oid]['value_type']!=value_type:raise ValueError('Hash bucket type alias mismatch')
   return oid
  self.objects[oid].update(value_type=value_type,key=self.string(self.field(ptr,'BUCKET_CONTENTS','key')),khash=self.field(ptr,'BUCKET_CONTENTS','khash'),times_found=self.field(ptr,'BUCKET_CONTENTS','times_found'),data=self.value_handler(value_type)(self.field(ptr,'BUCKET_CONTENTS','data')),next=self.bucket(self.field(ptr,'BUCKET_CONTENTS','next'),value_type))
  return oid
 def array(self,ptr):
  return self.record(ptr,'ARRAY','indexed_array',{'head':self.array_element,'lastref':self.array_element})
 def array_element(self, ptr):
  # Reserve each ID once, then fill its fields. Both directions of the ring
  # (including the sentinel and any cached lastref) retain the same aliases.
  pending = []
  def reserve(address):
   if not address:
    return None
   reference, fresh = self.new('array_element', address)
   if fresh:
    pending.append((address, reference))
   return reference

  root = reserve(ptr)
  while pending:
   address, reference = pending.pop()
   def field(name):
    return self.field(address, 'ARRAY_ELEMENT', name)
   fields = {'ind': field('ind'), 'value': self.string(field('value')),
             'next': reserve(field('next')), 'prev': reserve(field('prev'))}
   self.objects[reference].update(source_type='ARRAY_ELEMENT', fields=fields)
  return root
 def alias(self,ptr):return self.record(ptr,'alias_t','alias',{'name':self.string,'value':self.string})
 def hashed_path(self,ptr):return self.record(ptr,'PATH_DATA','hashed_path',{'path':self.string})
 def compspec(self,ptr):
  fields=['globpat','words','prefix','suffix','funcname','command','lcommand','filterpat']
  return self.record(ptr,'COMPSPEC','completion_spec',{name:self.string for name in fields})
 def word(self,ptr):return self.record(ptr,'WORD_DESC','word',{'word':self.string})
 def word_list(self,ptr):return self.record(ptr,'WORD_LIST','word_list',{'word':self.word,'next':self.word_list})
 def redirect(self,ptr):
  if not ptr:return None
  oid,new=self.new('redirect',ptr)
  if not new:return oid
  rflags=self.field(ptr,'REDIRECT','rflags');instruction=self.field(ptr,'REDIRECT','instruction')
  redirector=self.field(ptr,'REDIRECT','redirector');redirectee=self.field(ptr,'REDIRECT','redirectee')
  def fd(bits):return struct.unpack('<i',struct.pack('<Q',bits&((1<<64)-1))[:4])[0]
  origin={'kind':'word','value':self.word(redirector)} if rflags&1 else {'kind':'fd','value':fd(redirector)}
  target={'kind':'fd','value':fd(redirectee)} if instruction in (6,7,9,15,16) else {'kind':'word','value':self.word(redirectee)}
  enums=next(f['enum'] for f in self.layouts['REDIRECT']['fields'] if f['name']=='instruction');names={v:k for k,v in enums.items()}
  if instruction not in names:raise ValueError('Unknown redirection instruction')
  self.objects[oid].update(rflags=rflags,flags=self.field(ptr,'REDIRECT','flags'),instruction=instruction,instruction_name=names[instruction],redirector=origin,redirectee=target,here_doc_eof=self.string(self.field(ptr,'REDIRECT','here_doc_eof')),next=self.redirect(self.field(ptr,'REDIRECT','next')))
  return oid
 def command(self,ptr):
  if not ptr:return None
  oid,new=self.new('command',ptr)
  if not new:return oid
  kind=self.field(ptr,'COMMAND','type');body=self.field(ptr,'COMMAND','value')
  types={0:'FOR_COM',1:'CASE_COM',2:'WHILE_COM',3:'IF_COM',4:'SIMPLE_COM',5:'SELECT_COM',6:'CONNECTION',7:'FUNCTION_DEF',8:'WHILE_COM',9:'GROUP_COM',10:'ARITH_COM',11:'COND_COM',12:'ARITH_FOR_COM',13:'SUBSHELL_COM',14:'COPROC_COM'}
  if kind not in types:raise ValueError('Unknown command AST variant')
  self.objects[oid].update(command_type=kind,flags=self.field(ptr,'COMMAND','flags'),line=self.field(ptr,'COMMAND','line'),redirects=self.redirect(self.field(ptr,'COMMAND','redirects')),body_type=types[kind],body=self.body(body,types[kind]))
  return oid
 def function_def(self,ptr):return self.body(ptr,'FUNCTION_DEF')
 def body(self,ptr,typ):
  maps={
   'FOR_COM':{'name':self.word,'map_list':self.word_list,'action':self.command},
   'SELECT_COM':{'name':self.word,'map_list':self.word_list,'action':self.command},
   'CASE_COM':{'word':self.word,'clauses':lambda p:self.body(p,'PATTERN_LIST')},
   'PATTERN_LIST':{'patterns':self.word_list,'action':self.command,'next':lambda p:self.body(p,'PATTERN_LIST')},
   'WHILE_COM':{'test':self.command,'action':self.command},
   'IF_COM':{'test':self.command,'true_case':self.command,'false_case':self.command},
   'SIMPLE_COM':{'words':self.word_list,'redirects':self.redirect},
   'CONNECTION':{'first':self.command,'second':self.command},
   'FUNCTION_DEF':{'name':self.word,'command':self.command,'source_file':self.string},
   'GROUP_COM':{'command':self.command},
   'ARITH_COM':{'exp':self.word_list},
   'COND_COM':{'op':self.word,'left':lambda p:self.body(p,'COND_COM'),'right':lambda p:self.body(p,'COND_COM')},
   'ARITH_FOR_COM':{'init':self.word_list,'test':self.word_list,'step':self.word_list,'action':self.command},
   'SUBSHELL_COM':{'command':self.command},
   'COPROC_COM':{'name':self.string,'command':self.command},
  }
  return self.record(ptr,typ,'ast_body',maps[typ])
 def process_descriptor(self,ptr):
  return self.record(ptr,'PROCESS','process_descriptor',{'next':self.process_descriptor,'command':self.string})
 def job(self,ptr):
  if not ptr:return None
  if self.field(ptr,'JOB','cleanarg'):raise ValueError('Non-NULL job cleanup argument requires typed decoder')
  return self.record(ptr,'JOB','job',{'wd':self.string,'pipe':self.process_descriptor,'deferred':self.command,'j_cleanup':self.function,'cleanarg':lambda p:None})
 def pipeline_saver(self,ptr):
  return self.record(ptr,'struct pipeline_saver','pipeline_saver',{'pipeline':self.process_descriptor,'next':self.pipeline_saver})
 def job_state(self):
  addr,size=self.sym('js');state={}
  for field in self.layouts['struct jobstats']['fields']:
   name=field['name'];value=self.field(addr,'struct jobstats',name)
   state[name]=self.job(value) if field['type_code']==1 else value
  state['slots']=self.vector(self.pointer('jobs'),state['j_jobslots'],self.job,'job_slots')
  state['pipeline']=self.process_descriptor(self.pointer('the_pipeline'))
  state['saved_pipeline']=self.pipeline_saver(self.pointer('saved_pipeline'))
  state['scalars']={name:self.scalar(name) for name in ['pipeline_pgrp','last_asynchronous_pid','last_made_pid','shell_pgrp','terminal_pgrp','shell_tty','job_control']}
  addr,size=self.sym('bgpids');cache={name:self.field(addr,'struct bgpids',name) for name in ['head','nalloc','npid']};ptr=self.field(addr,'struct bgpids','storage')
  if not 0<=cache['nalloc']<=1048576:raise ValueError('Oversized cached PID table')
  records=[];stride=self.layouts['struct pidstat']['size']
  if ptr:
   for i in range(cache['nalloc']):records.append({f['name']:self.field(ptr+i*stride,'struct pidstat',f['name']) for f in self.layouts['struct pidstat']['fields']})
  elif cache['nalloc']:raise ValueError('Missing allocated PID cache')
  cache['slots']=records;state['background_pid_cache']=cache
  return state
 def export(self):
  result=super().export();graph={}
  graph['variable_contexts']={name:self.context(self.pointer(name)) for name in ['shell_variables','global_variables']}
  graph['tables']={name:self.table(self.pointer(name),kind) for name,kind in [('temporary_env','variable'),('shell_functions','variable'),('shell_function_defs','function_def'),('aliases','alias'),('hashed_filenames','path'),('prog_completes','compspec')]}
  addr,size=self.sym('dollar_vars')
  if size!=80:raise ValueError('Unexpected positional parameter array')
  graph['positional_parameters']={'first_ten':self.vector(addr,10,self.string,'positional_parameters'),'rest':self.word_list(self.pointer('rest_of_args')),'count':self.scalar('posparam_count')}
  count=self.scalar('directory_list_offset');graph['directory_stack']={'count':count,'capacity':self.scalar('directory_list_size'),'entries':self.vector(self.pointer('pushd_directory_list'),count,self.string,'directory_stack')}
  graph['jobs']=self.job_state();result['shell_graph']=graph
  return result
