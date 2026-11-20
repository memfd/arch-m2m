# SPDX-License-Identifier: MIT
"""Run by GDB only for an owned fresh target. Never attach this to a source."""
import gdb,base64,hashlib,json,os,struct,sys
from pathlib import Path
request_path=Path(os.environ['BASH_SEMANTIC_REQUEST']);request=json.loads(request_path.read_text())
sys.path.insert(0,request['python_root'])
from semantic.adapters.bash.profile import facts,ELFS,ADAPTER
from semantic.adapters.bash.encoding import decoded
from semantic.adapters.bash.validate import validate_state
base=Path(request['scratch']);pid=request['target']['pid'];owner=request['target'];proc=Path('/proc')/str(pid)
handle=0;ptrs=0;attached=False;phase='ownership'
try:
 assert request_path.is_absolute() and request_path.parent==base and not request_path.is_symlink()
 assert owner['fresh_target']is True and not(base/'import-report.json').exists() and not(base/'import-error.json').exists()
 assert Path('/proc/sys/kernel/random/boot_id').read_text().strip()==owner['boot_id']
 st=proc.joinpath('stat').read_text().rsplit(')',1)[1].split();assert st[19]==str(owner['start_ticks']) and int(st[1])==owner['supervisor']
 assert os.readlink(proc/'ns/pid')==owner['pid_namespace']==os.readlink('/proc/self/ns/pid');assert os.readlink(proc/'ns/mnt')==owner['mount_namespace']==os.readlink('/proc/self/ns/mnt')
 for module,spec in ELFS.items():
  with open(spec['path'],'rb')as stream:assert hashlib.file_digest(stream,'sha256').hexdigest()==spec['sha256']
 assert proc.joinpath('exe').resolve()==Path('/usr/bin/bash');assert hashlib.sha256(Path(request['helper']).read_bytes()).hexdigest()==request['helper_sha256']
 state=json.loads((base/'state.json').read_text());validate_state(state)
 plan=json.loads((base/'plan.json').read_text());assert plan['schema']=='bash-native-target-plan/v1' and plan['adapter']==ADAPTER and plan['target_only']is True
 metadata=facts();symbols=metadata['symbols'];functions=metadata['functions'];layout=metadata['layouts'];tty_layout=layout
 config_types={'target_'+m:entries for m,entries in metadata['config_tables'].items()}
 heap=(base/'heap.bin').read_bytes();assert hashlib.sha256(heap).hexdigest()==plan['heap_sha256'];mode=plan['mode']
 for setting in ['confirm off','pagination off','auto-load off','debuginfod enabled off','print thread-events off']:gdb.execute('set '+setting)
 gdb.execute('attach %d'%pid,to_string=True);attached=True;inf=gdb.selected_inferior();maps=proc.joinpath('maps').read_text().splitlines();bases={}
 for module,spec in ELFS.items():
  matches=[int(line.split('-')[0],16)for line in maps if line.split()[2]=='00000000'and line.split()[-1]==spec['path']];assert len(matches)==1;bases[module]=matches[0]
 def value(expression):return int(gdb.parse_and_eval(expression))
 def function(name):
  vals={bases[m]+a for m,t in functions.items()for a in t.get(name,[])};assert len(vals)==1,('function resolution',name);return vals.pop()
 def call(name,signature,args):return value('((%s)%d)(%s)'%(signature,function(name),args))
 def voidcall(name,signature,args):gdb.execute('call ((%s)%d)(%s)'%(signature,function(name),args),to_string=True)
 def symbol(name):
  for m in ['bash','readline']:
   if name in symbols[m]:
    rows=symbols[m][name];assert len(rows)==1,('ambiguous object',name);return bases[m]+rows[0][0],rows[0][1]
  raise ValueError('Missing target global '+name)
 def cstring(addr):
  out=bytearray()
  while addr:
   raw=bytes(inf.read_memory(addr,min(4096-addr%4096,4096)));zero=raw.find(b'\0')
   if zero>=0:return bytes(out)+raw[:zero]
   out+=raw;addr+=len(raw);assert len(out)<16*1024*1024
  return None
 def scalar(name):
  a,n=symbol(name);return int.from_bytes(inf.read_memory(a,n),'little',signed=False)
 def putscalar(name,val):
  a,n=symbol(name);raw=(val&((1<<(n*8))-1)).to_bytes(n,'little');inf.write_memory(a,raw);return raw
 def fieldoff(typ,name):return next(f['bitpos']//8 for f in layout[typ]['fields']if f['name']==name)
 def config_table(module,name):
  spec=config_types['target_'+module][name];out={};addr=bases[module]+spec['rva']
  for at in range(0,spec['size'],spec['entry_size']):
   raw=bytes(inf.read_memory(addr+at,spec['entry_size']));row={f['name']:int.from_bytes(raw[f['offset']:f['offset']+f['size']],'little')for f in spec['fields']}
   if not row['name']:break
   namevalue=chr(row['name'])if name=='shell_flags'else cstring(row['name']).decode('ascii');out[namevalue]=row
  return out
 roots={r['name']:symbol(r['name'])for r in plan['globals']};external={}
 for ref,description in plan['external_functions'].items():
  module=description['module'];vals={bases[module]+a for name in description['symbols'] for a in functions[module].get(name,[])};assert len(vals)==1,('external function',ref);external[ref]=vals.pop()
 for name in ['change_flag','set_minus_o_option','shopt_setopt','rl_variable_bind','setifs','stupidly_hack_special_variables','set_shellopts','set_bashopts','rl_set_prompt','rl_deprep_terminal','rl_prep_terminal','rl_forced_update_display']:function(name)
 target_shopt=config_table('bash','shopt_vars');target_flags=config_table('bash','shell_flags');target_boolean=config_table('readline','boolean_varlist');target_o=config_table('bash','o_options')
 assert all(r['name']in target_o for r in plan['config_tables']['o_options']);assert all(r['name']in target_boolean for r in plan['config_tables']['boolean_varlist'])
 # Alias accepted by target shopt implementation is explicit, never guessed by backing symbol.
 option_alias={'assoc_expand_once':'array_expand_once'}
 disabled_source_build_options=[]
 for row in plan['config_tables']['shopt_vars']:
  if row['name']not in target_shopt and option_alias.get(row['name'])not in target_shopt:
   assert row['name']=='syslog_history'and not row['value'],('unsupported enabled shopt',row['name'])
   disabled_source_build_options.append(row['name'])
 expected_sig=base64.b64decode(plan['integer_arrays']['sigmodes']['base64']);sigaddr,sigsize=symbol('sigmodes')
 hard_source=struct.unpack('<%dI'%(sigsize//4),expected_sig);hard_target=struct.unpack('<%dI'%(sigsize//4),bytes(inf.read_memory(sigaddr,sigsize)))
 assert all((a&2)==(b&2)for a,b in zip(hard_source,hard_target)),'Fresh native inherited hard-ignore signals differ'
 trapaddr,trapsize=symbol('trap_list');assert bytes(inf.read_memory(trapaddr,trapsize))==bytes(trapsize),'Target already has configured traps'
 assert scalar('rl_done')==0 and not scalar('rl_readline_state')&0x80000
 assert scalar('history_length')==0 and scalar('rl_point')==0 and scalar('rl_end')==0,'Target has user input/history already'
 assert scalar('interactive')==1 and scalar('executing')==0 and scalar('waiting_for_child')==0,'Target is not a fresh native prompt'
 terminal_ref=state['process']['readline']['strings']['rl_terminal_name'];terminal_obj=state['process']['objects'][terminal_ref]
 assert cstring(scalar('rl_terminal_name'))==decoded(terminal_obj['storage'])[:terminal_obj['cstring_length']],'Target terminal constructor differs'
 phase='kernel_context'
 kernel_context=request.get('kernel_context')
 if kernel_context:
  cwd=decoded(kernel_context['cwd']);assert cwd.startswith(b'/')and b'\0'not in cwd
  temp=value('(void*)malloc(%d)'%(len(cwd)+1));inf.write_memory(temp,cwd+b'\0')
  try:assert value('(int)chdir((const char*)%d)'%temp)==0,'Prepared private filesystem lacks saved native cwd'
  finally:gdb.execute('call (void)free((void*)%d)'%temp,to_string=True)
  value('(unsigned int)umask(%d)'%kernel_context['umask'])
 original_runtime={}
 original_hash_cache=scalar('hashed_filenames')
 original_variable_roots={name:scalar(name)for name in ['shell_variables','global_variables']}
 for name in plan['runtime_variable_objects']:
  ptr=call('find_variable','void *(*)(const char *)',json.dumps(name));assert ptr;original_runtime[name]=bytes(inf.read_memory(ptr,layout['SHELL_VAR']['size']))
 phase='allocating'
 handle=value('(void*)dlopen(%s,2)'%json.dumps(str(Path(request['helper']))));assert handle;loader=value('(void*)dlsym((void*)%d,"bash_heap_load")'%handle);assert loader
 ptrs=value('((void *(*)(const char*))%d)(%s)'%(loader,json.dumps(str(base/'heap.bin'))));assert ptrs;n=struct.unpack('<Q',bytes(inf.read_memory(ptrs,8)))[0];assert n==plan['object_count'];addresses=list(struct.unpack('<%dQ'%n,bytes(inf.read_memory(ptrs+8,8*n))));fixed=set()
 for name,idx in plan['fixed_keymaps'].items():
  addr,size=symbol(name);assert size==plan['object_sizes'][idx];gdb.execute('call (void)free((void*)%d)'%addresses[idx],to_string=True);addresses[idx]=addr;fixed.add(idx)
 records=[];at=16
 for size in plan['object_sizes']:
  assert struct.unpack_from('<Q',heap,at)[0]==size;at+=8;records.append(bytearray(heap[at:at+size]));at+=size
 for i,off,target in plan['relocations']:struct.pack_into('<Q',records[i],off,external[target['external']]if isinstance(target,dict)else addresses[target])
 # The explicit generated-runtime exceptions preserve the source variable attributes.
 for name,idx in plan['runtime_variable_objects'].items():
  old=original_runtime[name];off=fieldoff('SHELL_VAR','value');records[idx][off:off+8]=old[off:off+8];off=fieldoff('SHELL_VAR','exportstr');records[idx][off:off+8]=bytes(8)
 for i,(addr,raw)in enumerate(zip(addresses,records)):
  if i not in fixed:inf.write_memory(addr,raw)
 # Apply options through stock setters while they still own fresh initialization data.
 phase='configuring'
 settings={'shell_flags':0,'minus_o':0,'shopt':0,'readline_booleans':0}
 for row in plan['config_tables']['shell_flags']:
  name=row['name'];actual=int.from_bytes(inf.read_memory(target_flags[name]['value'],4),'little');wanted=int(bool(row['value']))
  if actual!=wanted:assert call('change_flag','int(*)(int,int)','%d,%d'%(ord(name),45 if wanted else 43))!=-1
  settings['shell_flags']+=1
 for row in plan['config_tables']['o_options']:
  name=row['name']
  if name in ['emacs','vi']:continue # rl_editing_mode and complete named maps are committed together.
  wanted=int(bool(row['variable']))if row.get('variable')is not None else int(bool(next(r['value']for r in plan['config_tables']['shell_flags']if ord(r['name'])==row['letter'])))
  assert call('set_minus_o_option','int(*)(int,const char*)','%d,%s'%(45 if wanted else 43,json.dumps(name)))==0
  settings['minus_o']+=1
 for row in plan['config_tables']['shopt_vars']:
  name=row['name']
  if name in disabled_source_build_options:continue
  actualname=name if name in target_shopt else option_alias[name]
  assert call('shopt_setopt','int(*)(const char*,int)','%s,%d'%(json.dumps(actualname),int(bool(row['value']))))==0;settings['shopt']+=1
 for row in plan['config_tables']['boolean_varlist']:
  assert call('rl_variable_bind','int(*)(const char*,const char*)','%s,%s'%(json.dumps(row['name']),json.dumps('on'if row['value']else'off')))==0;settings['readline_booleans']+=1
 # A foreground constructor needs only its own Enter binding. Leave the new
 # Bash's native fixed maps in place until it is waiting for the actual child.
 if mode=='prompt':
  for idx in fixed:inf.write_memory(addresses[idx],records[idx])
 phase='builtins'
 builtin_pointer=scalar('shell_builtins');builtin_stride=layout['struct builtin']['size'];builtin_rows={}
 for index in range(scalar('num_shell_builtins')):
  at=builtin_pointer+index*builtin_stride;name=cstring(int.from_bytes(inf.read_memory(at+fieldoff('struct builtin','name'),8),'little'))
  if name is not None:builtin_rows[name]=at
 assert set(builtin_rows)=={decoded(r['name'])for r in plan['builtins']},'Native builtin set differs'
 for row in plan['builtins']:
  at=builtin_rows[decoded(row['name'])];fp=int.from_bytes(inf.read_memory(at+fieldoff('struct builtin','function'),8),'little');expected=0 if row['function']is None else external[row['function']]
  assert fp==expected,'Native builtin function differs'
  flags_at=at+fieldoff('struct builtin','flags');actual=int.from_bytes(inf.read_memory(flags_at,4),'little');assert actual&~1==row['flags']&~1,'Unsupported builtin flag transformation'
  inf.write_memory(flags_at,struct.pack('<I',row['flags']))
 phase='committing_roots'
 root_expected={}
 for entry in plan['globals']:
  name=entry['name'];addr,size=roots[name];kind=entry['kind']
  if kind=='embedded_object':raw=bytes(records[entry['object']]);assert len(raw)==size
  elif kind=='bytes':raw=base64.b64decode(entry['storage']['base64']);assert len(raw)==size and hashlib.sha256(raw).hexdigest()==entry['storage']['sha256']
  else:
   if kind=='pointer':
    target=entry['object'];v=0 if target is None else external[target['external']]if isinstance(target,dict)else addresses[target];assert size==8
   elif kind=='runtime_pid':v=pid
   else:v=entry['value']
   assert size in [1,2,4,8];raw=(v&((1<<(8*size))-1)).to_bytes(size,'little')
  inf.write_memory(addr,raw);root_expected[name]=raw
 # Readline's teardown returns this cached alias, not rl_line_buffer directly.
 # Rebinding only the public pointer loses the first accepted line.
 if mode=='prompt':voidcall('_rl_set_the_line','void(*)(void)','')
 alias_rows=symbols['readline']['the_line'];assert len(alias_rows)==1
 alias_address=bases['readline']+alias_rows[0][0]
 assert int.from_bytes(inf.read_memory(alias_address,8),'little')==scalar('rl_line_buffer')
 phase='native_backing_state'
 ifs=plan['ifs_variable_object'];voidcall('setifs','void(*)(void*)','(void*)%d'%(0 if ifs is None else addresses[ifs]))
 for name in plan['special_variable_names']:
  if name not in ['IFS','COMP_WORDBREAKS']:voidcall('stupidly_hack_special_variables','void(*)(const char*)',json.dumps(name))
 # Rebuild locale caches even when LC_ALL is absent from the transplanted variables.
 # Exact stock locale.c owns default_locale as a savestring allocation.
 locale_profile=plan['locale_environment'];assert set(locale_profile)<= {'LANG'}
 startup_locale=plan['startup_locale'];expected_locale=locale_profile.get('LANG',startup_locale).encode();default=scalar('default_locale')
 if cstring(default)!=startup_locale.encode():
  assert not default or default not in [scalar('lc_all'),scalar('lang')]
  replacement=value('(char*)strdup('+json.dumps(startup_locale)+')');assert replacement;inf.write_memory(symbol('default_locale')[0],struct.pack('<Q',replacement))
  if default:gdb.execute('call (void)free((void*)%d)'%default,to_string=True)
 voidcall('set_default_lang','void(*)(void)','')
 assert cstring(scalar('lc_all'))in [None,b'']and cstring(scalar('lang'))==locale_profile.get('LANG','').encode()
 normalize_locale=lambda x:x.lower().replace(b'-',b'').replace(b'_',b'')
 assert normalize_locale(cstring(value('(char*)setlocale(6,(const char*)0)')))==normalize_locale(expected_locale)
 # Locale is recreated by the target libc, never copied from source caches.
 # This cache is generated from the current UTS hostname; user HOSTNAME and
 # previously decoded prompt/scrollback strings are deliberately independent.
 hostbuf=value('(void*)calloc(1,256)');assert value('(int)gethostname((char*)%d,256)'%hostbuf)==0;hostname=cstring(hostbuf);hostaddr=scalar('current_host_name');oldhost=cstring(hostaddr)
 if oldhost!=hostname:
  if oldhost is not None and len(hostname)<=len(oldhost):inf.write_memory(hostaddr,hostname+b'\0')
  else:
   replacement=value('(char*)strdup((char*)%d)'%hostbuf);assert replacement;inf.write_memory(symbol('current_host_name')[0],struct.pack('<Q',replacement))
 gdb.execute('call (void)free((void*)%d)'%hostbuf,to_string=True);assert cstring(scalar('current_host_name'))==hostname
 voidcall('set_shellopts','void(*)(void)','');voidcall('set_bashopts','void(*)(void)','')
 # Regenerate environment lazily from the activated variables after derived identities/options change.
 root_expected['array_needs_making']=putscalar('array_needs_making',1)
 # Preserve the source wall-clock SECONDS anchor, not the fresh fixture creation time.
 addr,size=symbol('shellstart');assert size==16;inf.write_memory(addr,struct.pack('<qq',plan['shellstart']['tv_sec'],plan['shellstart']['tv_usec']))
 # Source application termios uses numeric baud in target fields, while kernel flags stay encoded.
 tio=plan['tty']['otio'];raw=bytearray(tty_layout['struct termios']['size'])
 for field in tty_layout['struct termios']['fields']:
  fieldvalue=tio[field['name']];data=decoded(fieldvalue)if isinstance(fieldvalue,dict)else fieldvalue.to_bytes(field['size'],'little');off=field['bitpos']//8;raw[off:off+len(data)]=data
 addr,size=symbol('otio');assert size==len(raw);inf.write_memory(addr,raw)
 voidcall('rl_deprep_terminal','void(*)(void)','')
 if mode=='prompt':
  meta=next((r['value']for r in plan['config_tables']['boolean_varlist']if r['name']=='input-meta'),1);voidcall('rl_prep_terminal','void(*)(int)',str(int(bool(meta))))
 else:
  spec=tty_layout['_RL_TTY_CHARS'];raw=bytearray(spec['size']);wanted=plan['tty']['_rl_tty_chars']
  for f in spec['fields']:
   off=f['bitpos']//8;raw[off:off+f['size']]=wanted[f['name']].to_bytes(f['size'],'little')
  addr,size=symbol('_rl_tty_chars');assert size==len(raw);inf.write_memory(addr,raw)

 # Terminal initialization may bind stty controls; exact saved user bindings take precedence.
 if mode=='prompt':
  for ref,idx in plan['object_ids'].items():
   if '/keymap:'in ref:inf.write_memory(addresses[idx],records[idx])
  for entry in plan['globals']:
   if entry['group']=='readline_keymap_aliases':inf.write_memory(roots[entry['name']][0],root_expected[entry['name']])
  prompt=plan['prompt_object'];assert call('rl_set_prompt','int(*)(const char*)','(char*)%d'%(0 if prompt is None else addresses[prompt]))==0
  call('rl_forced_update_display','int(*)(void)','')
 # Native setup routines may change transient command status; preserve the source visible status last.
 for name in ['last_command_exit_value','last_command_exit_signal']:
  if name in root_expected:inf.write_memory(roots[name][0],root_expected[name])
 phase='verifying'
 readback_differences=[]
 for name,expected in root_expected.items():
  addr,size=roots[name]
  if bytes(inf.read_memory(addr,size))!=expected:readback_differences.append(name)
 assert not readback_differences,('root readback changed',readback_differences)
 # Validate normal current line/history through the stock graph roots, excluding generated caches.
 for name in ['rl_line_buffer','rl_undo_list','the_history','real_history','shell_variables','global_variables','shell_functions','aliases','hashed_filenames','prog_completes']:
  if name in roots:assert bytes(inf.read_memory(*roots[name]))==root_expected[name]
 assert not scalar('running_trap') and not scalar('trapped_signal_received')
 # Readline must retain the source tty controls, after semantic baud conversion.
 for name in ['otio','_rl_tty_chars']:
  spec=tty_layout['struct termios'if name=='otio'else'_RL_TTY_CHARS'];a,n=symbol(name);assert n==spec['size'];raw=bytes(inf.read_memory(a,n));wanted=plan['tty'][name]
  for f in spec['fields']:
   off=f['bitpos']//8;actual=raw[off:off+f['size']];expected=decoded(wanted[f['name']])if f['type_code']==2 else wanted[f['name']].to_bytes(f['size'],'little')
   if name=='otio'and f['name']=='c_cflag':assert int.from_bytes(actual,'little')&~(0x100f|(0x100f<<16))==int.from_bytes(expected,'little')&~(0x100f|(0x100f<<16))
   else:assert actual==expected,('TTY field mismatch',name,f['name'])
 for name,row in {n:plan['integer_arrays'][n]for n in ['ifs_cmap','ifs_firstc']}.items():
  a,n=symbol(name);assert bytes(inf.read_memory(a,n))==decoded(row)
 if mode=='prompt':
  for name,idx in plan['fixed_keymaps'].items():assert bytes(inf.read_memory(addresses[idx],len(records[idx])))==records[idx]
 if mode=='foreground-child':
  # The orchestrator launches only the already verified native Nano argv.
  # Do not add that constructor operation to the imported user history.
  putscalar('remember_on_history',0);putscalar('enable_history_list',0)
  putscalar('history_offset',scalar('history_length'));putscalar('history_expansion',0);putscalar('echo_command_at_execute',0)
  # Constructor input must not run source PS0/PROMPT_COMMAND or other shell
  # expansions. Temporarily retain the fresh native variable contexts, while
  # the already materialized source export_env supplies the child environment.
  for name,pointer in original_variable_roots.items():putscalar(name,pointer)
  putscalar('array_needs_making',0)
  # Use a separate native constructor cache, leaving the imported source cache
  # intact for finalization. This pins argv0='nano' without changing argv/env.
  child_argv=[decoded(row)for row in request['child_argv']]
  child_environment=[decoded(row)for row in request['child_environment']]
  assert child_argv[0]in [b'nano',b'/usr/bin/nano']
  putscalar('hashed_filenames',original_hash_cache);putscalar('hashing_enabled',1)
  voidcall('phash_create','void(*)(void)','')
  voidcall('phash_insert','void(*)(char*,char*,int,int)',json.dumps(child_argv[0].decode('ascii'))+',"/usr/bin/nano",0,0')
  environment_pointer=value('(void*)calloc(%d,8)'%(len(child_environment)+1));assert environment_pointer
  for index,entry in enumerate(child_environment):
   string=value('(void*)malloc(%d)'%(len(entry)+1));assert string;inf.write_memory(string,entry+b'\0');inf.write_memory(environment_pointer+index*8,struct.pack('<Q',string))
  putscalar('export_env',environment_pointer);putscalar('export_env_size',len(child_environment)+1);putscalar('export_env_index',len(child_environment));putscalar('array_needs_making',0)
  line=b' '.join(b"'"+word.replace(b"'",b"'\\''")+b"'"for word in child_argv)
  buffer=value('(void*)malloc(%d)'%(len(line)+1));assert buffer;inf.write_memory(buffer,line+b'\0')
  try:voidcall('rl_replace_line','void(*)(const char*,int)','(char*)%d,1'%buffer)
  finally:gdb.execute('call (void)free((void*)%d)'%buffer,to_string=True)
  putscalar('rl_point',len(line))
  for key in [10,13]:assert call('rl_bind_key','int(*)(int,void*)','%d,(void*)%d'%(key,function('rl_newline')))==0
 else:
  # Register command strings with target-native signal handlers. No trap body
  # is parsed or executed; pending/running traps were rejected at export.
  for trap in plan['traps']:
   number=trap['signal'];kind=trap['disposition']
   if kind=='default':voidcall('restore_default_signal','void(*)(int)',str(number))
   elif kind=='ignore':voidcall('ignore_signal','void(*)(int)',str(number))
   else:
    command=decoded(trap['command']);buffer=value('(void*)malloc(%d)'%(len(command)+1));assert buffer;inf.write_memory(buffer,command+b'\0')
    try:voidcall('set_signal','void(*)(int,const char*)','%d,(char*)%d'%(number,buffer))
    finally:gdb.execute('call (void)free((void*)%d)'%buffer,to_string=True)
 gdb.execute('call (void)free((void*)%d)'%ptrs,to_string=True);ptrs=0;assert value('(int)dlclose((void*)%d)'%handle)==0;handle=0;assert request['helper']not in(proc/'maps').read_text()
 phase='complete'
 report={'status':'BASH_NATIVE_STATE_IMPORTED'if mode=='prompt'else'BASH_STATE_PREPARED_FOR_CHILD','adapter':ADAPTER,'logical_id':state['logical_id'],'mode':mode,'objects':len(records),'active_roots':len(roots),'fixed_native_keymaps':len(fixed),'readline_return_buffer_alias_equal':True,'helper_unmapped':True,'source_commands_executed':False,'requires_foreground_child_finalize':mode=='foreground-child','constructor_line_loaded':mode=='foreground-child','constructor_input_hex':'0a'if mode=='foreground-child'else None}
 (base/'import-report.json').write_text(json.dumps(report,indent=2)+'\n');(base/'target-addresses.json').write_text(json.dumps({'objects':addresses,'roots':roots})+'\n');gdb.execute('detach',to_string=True);attached=False;print(json.dumps(report))
except BaseException as error:
 failure={'status':'DIRTY_FRESH_TARGET_DISCARD','phase':phase,'error_type':type(error).__name__,'error':str(error),'rollback_claimed':False}
 (base/'import-error.json').write_text(json.dumps(failure,indent=2)+'\n')
 raise
