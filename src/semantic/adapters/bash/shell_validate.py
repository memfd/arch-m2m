# SPDX-License-Identifier: MIT
"""Validate serialized typed shell graphs without evaluating saved shell code."""
import collections,json
from pathlib import Path
from .encoding import decoded
from .profile import facts

OBJECT_KINDS={'shell_variable','variable_context','hash_table','hash_bucket','indexed_array',
 'array_element','alias','hashed_path','completion_spec','word','word_list','redirect',
 'command','ast_body','process_descriptor','job','pipeline_saver','job_slots',
 'positional_parameters','directory_stack','environment_vector'}
TYPES={
 'SHELL_VAR':('shell_variable',{'name':'bytes','value':None,'exportstr':'bytes','dynamic_value':'function','assign_func':'function'}),
 'VAR_CONTEXT':('variable_context',{'name':'bytes','up':'variable_context','down':'variable_context','table':'hash_table'}),
 'ARRAY':('indexed_array',{'head':'array_element','lastref':'array_element'}),
 'ARRAY_ELEMENT':('array_element',{'value':'bytes','next':'array_element','prev':'array_element'}),
 'alias_t':('alias',{'name':'bytes','value':'bytes'}),'PATH_DATA':('hashed_path',{'path':'bytes'}),
 'COMPSPEC':('completion_spec',{x:'bytes' for x in ['globpat','words','prefix','suffix','funcname','command','lcommand','filterpat']}),
 'WORD_DESC':('word',{'word':'bytes'}),'WORD_LIST':('word_list',{'word':'word','next':'word_list'}),
 'PROCESS':('process_descriptor',{'next':'process_descriptor','command':'bytes'}),
 'JOB':('job',{'wd':'bytes','pipe':'process_descriptor','deferred':'command','j_cleanup':'function','cleanarg':None}),
 'struct pipeline_saver':('pipeline_saver',{'pipeline':'process_descriptor','next':'pipeline_saver'}),
 'FOR_COM':('ast_body',{'name':'word','map_list':'word_list','action':'command'}),
 'SELECT_COM':('ast_body',{'name':'word','map_list':'word_list','action':'command'}),
 'CASE_COM':('ast_body',{'word':'word','clauses':'ast_body'}),
 'PATTERN_LIST':('ast_body',{'patterns':'word_list','action':'command','next':'ast_body'}),
 'WHILE_COM':('ast_body',{'test':'command','action':'command'}),
 'IF_COM':('ast_body',{'test':'command','true_case':'command','false_case':'command'}),
 'SIMPLE_COM':('ast_body',{'words':'word_list','redirects':'redirect'}),
 'CONNECTION':('ast_body',{'first':'command','second':'command'}),
 'FUNCTION_DEF':('ast_body',{'name':'word','command':'command','source_file':'bytes'}),
 'GROUP_COM':('ast_body',{'command':'command'}),'ARITH_COM':('ast_body',{'exp':'word_list'}),
 'COND_COM':('ast_body',{'op':'word','left':'ast_body','right':'ast_body'}),
 'ARITH_FOR_COM':('ast_body',{'init':'word_list','test':'word_list','step':'word_list','action':'command'}),
 'SUBSHELL_COM':('ast_body',{'command':'command'}),'COPROC_COM':('ast_body',{'name':'bytes','command':'command'})}
COMMAND_TYPES={0:'FOR_COM',1:'CASE_COM',2:'WHILE_COM',3:'IF_COM',4:'SIMPLE_COM',5:'SELECT_COM',6:'CONNECTION',7:'FUNCTION_DEF',8:'WHILE_COM',9:'GROUP_COM',10:'ARITH_COM',11:'COND_COM',12:'ARITH_FOR_COM',13:'SUBSHELL_COM',14:'COPROC_COM'}
VALUE_KINDS={'variable':'shell_variable','string':'bytes','alias':'alias','path':'hashed_path','function_def':'ast_body','compspec':'completion_spec'}

def validate_shell_graph(proc):
 objects=proc['objects'];graph=proc['shell_graph'];counts=collections.Counter()
 layouts=facts()['layouts']
 def ref(oid,kind,typ=None):
  if oid is None:return None
  if oid not in objects or objects[oid]['kind']!=kind:raise ValueError('Invalid shell graph '+kind+' reference')
  obj=objects[oid]
  if typ is not None and obj.get('source_type')!=typ:raise ValueError('Incompatible shell source type')
  return obj
 for oid,obj in objects.items():
  kind=obj['kind']
  if kind not in OBJECT_KINDS:continue
  counts[kind]+=1
  if 'source_type' in obj:
   typ=obj['source_type']
   if typ not in TYPES or TYPES[typ][0]!=kind:raise ValueError('Unknown typed shell object')
   fields=obj['fields'];mapping=TYPES[typ][1]
   if set(fields)!={f['name'] for f in layouts[typ]['fields']}:raise ValueError('Missing or extra shell object fields')
   for f in layouts[typ]['fields']:
    name=f['name'];value=fields[name]
    if name in mapping:
     target=mapping[name]
     if target is not None:ref(value,target)
     elif typ=='JOB' and value is not None:raise ValueError('Unsupported nonnull job cleanup argument')
    elif f['type_code']==2:
     if len(decoded(value))!=f['size']:raise ValueError('Wrong inline shell array size')
    elif f['type_code'] in (8,5,21):
     if type(value)!=int:raise ValueError('Wrong shell scalar type')
     if 'enum' in f and value not in f['enum'].values():raise ValueError('Unknown shell enum value')
    else:raise ValueError('Unclassified shell field')
   if typ=='SHELL_VAR':
    attr=fields['attributes'];vtype='command_ast' if attr&8 else 'associative_array' if attr&0x40 else 'indexed_array' if attr&4 else 'string'
    if obj['value_type']!=vtype:raise ValueError('Variable value/attributes disagree')
    ref(fields['value'],{'command_ast':'command','associative_array':'hash_table','indexed_array':'indexed_array','string':'bytes'}[vtype])
   if typ=='ARRAY':
    head=fields['head'];node=ref(head,'array_element');seen=set();cur=node['fields']['next'] if node else None;previous=head
    while cur and cur!=head:
     if cur in seen:raise ValueError('Non-sentinel cycle in indexed array')
     seen.add(cur);item=ref(cur,'array_element')['fields']
     if item['prev']!=previous:raise ValueError('Indexed array reverse link mismatch')
     previous=cur;cur=item['next']
    if node and (cur!=head or node['fields']['prev']!=previous):raise ValueError('Indexed array sentinel links mismatch')
    if len(seen)!=fields['num_elements']:raise ValueError('Indexed array length mismatch')
    if fields['lastref'] is not None and fields['lastref'] not in seen|{head}:raise ValueError('Indexed array cached element outside ring')
   continue
  if kind=='hash_table':
   if obj['nbuckets']!=len(obj['buckets']) or obj['value_type'] not in VALUE_KINDS:raise ValueError('Hash dimensions/type mismatch')
   seen=set()
   for index,head in enumerate(obj['buckets']):
    cur=head
    while cur:
     if cur in seen:raise ValueError('Duplicate/cyclic hash bucket')
     seen.add(cur);bucket=ref(cur,'hash_bucket')
     if bucket['value_type']!=obj['value_type']:raise ValueError('Hash value type mismatch')
     if bucket['khash']&(obj['nbuckets']-1)!=index:raise ValueError('Hash bucket index mismatch')
     cur=bucket['next']
   if len(seen)!=obj['nentries']:raise ValueError('Hash entry count mismatch')
  elif kind=='hash_bucket':
   ref(obj['key'],'bytes');ref(obj['next'],'hash_bucket');ref(obj['data'],VALUE_KINDS[obj['value_type']])
  elif kind in ('positional_parameters','directory_stack','job_slots','environment_vector'):
   if obj['length']!=len(obj['items']):raise ValueError('Shell vector count mismatch')
   for item in obj['items']:ref(item,'job' if kind=='job_slots' else 'bytes')
  elif kind=='command':
   if COMMAND_TYPES.get(obj['command_type'])!=obj['body_type']:raise ValueError('AST command union tag mismatch')
   ref(obj['body'],'ast_body',obj['body_type']);ref(obj['redirects'],'redirect')
  elif kind=='redirect':
   enum=next(f['enum'] for f in layouts['REDIRECT']['fields'] if f['name']=='instruction')
   if enum.get(obj['instruction_name'])!=obj['instruction']:raise ValueError('Redirect enum mismatch')
   ref(obj['next'],'redirect');ref(obj['here_doc_eof'],'bytes')
   for name,want in [('redirector','word' if obj['rflags']&1 else 'fd'),('redirectee','fd' if obj['instruction'] in (6,7,9,15,16) else 'word')]:
    operand=obj[name]
    if operand['kind']!=want:raise ValueError('Redirect union tag mismatch')
    if want=='word':ref(operand['value'],'word')
    elif type(operand['value'])!=int:raise ValueError('Redirect FD is not numeric')
  else:raise ValueError('Unvalidated shell object kind')
 for oid in graph['variable_contexts'].values():ref(oid,'variable_context')
 for oid in graph['tables'].values():ref(oid,'hash_table')
 pos=graph['positional_parameters'];vec=ref(pos['first_ten'],'positional_parameters')
 if vec is None or vec['length']!=10:raise ValueError('Positional parameter base vector mismatch')
 ref(pos['rest'],'word_list')
 dirs=graph['directory_stack'];vec=ref(dirs['entries'],'directory_stack')
 if dirs['count']!=(vec['length'] if vec else 0) or dirs['count']>dirs['capacity']:raise ValueError('Directory stack dimension mismatch')
 jobs=graph['jobs'];vec=ref(jobs['slots'],'job_slots')
 if jobs['j_jobslots']!=(vec['length'] if vec else 0):raise ValueError('Job slot count mismatch')
 for name in ['j_lastmade','j_lastasync']:ref(jobs[name],'job')
 ref(jobs['pipeline'],'process_descriptor');ref(jobs['saved_pipeline'],'pipeline_saver')
 cache=jobs['background_pid_cache']
 if cache['nalloc']!=len(cache['slots']):raise ValueError('Background PID cache allocation mismatch')
 return {'typed_shell_graph_verified':True,'shell_object_kinds':dict(counts),
         'job_slots':jobs['j_jobslots'],'job_count':jobs['j_njobs']}
