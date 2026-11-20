#!/usr/bin/python3
"""Read-only admission for pinned native interactive Bash at a command boundary.

Requires a frozen, externally guarded process set. No GDB, inferior calls or
user expressions run. Typed partial command lines are allowed; active shell
functions/scripts/loops and background jobs are outside this bounded profile.
"""
import hashlib,json,os
from pathlib import Path
import nano_stat_rebind
PROFILE=Path(__file__).with_name('bash-idle-layout.json')
def need(ok,message):
 if not ok:raise RuntimeError(message)
def digest(p):
 with Path(p).open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def inspect(pid, *, pre_resume=False):
 layout=json.loads(PROFILE.read_bytes());need(digest('/proc/%d/exe'%pid)==layout['bash_sha256'],'Unsupported Bash ABI for idle admission');need(digest(layout['readline_path'])==layout['readline_sha256'],'Unsupported Readline ABI for idle admission');memory=nano_stat_rebind.Memory(pid)
 try:
  bases={'bash':memory.bias()};rlstat=os.stat(layout['readline_path'])
  matches=[lo for lo,hi,perms,fields in memory.maps if fields[2]=='00000000'and int(fields[4])==rlstat.st_ino and tuple(int(x,16)for x in fields[3].split(':'))==(os.major(rlstat.st_dev),os.minor(rlstat.st_dev))];need(len(matches)==1,'Readline mapping identity differs');bases['readline']=matches[0]
  def scalar(name,signed=True):
   spec=layout['globals'][name];need(spec['bytes']in [1,2,4,8],'Non-scalar admission field');return int.from_bytes(memory.read(bases[spec.get('module','bash')]+spec['rva'],spec['bytes']),'little',signed=signed)
  def field(address,typ,name):
   f=layout[typ][name];return int.from_bytes(memory.read(address+f['offset'],f['bytes']),'little')
  values={name:scalar(name)for name in ['interactive','interactive_shell','executing','executing_builtin','executing_command_builtin','funcnest','parse_and_execute_level','running_trap','sourcelevel','subshell_environment','subshell_level','variable_context','waiting_for_child','reading_shell_script','loop_level','interrupt_execution','retain_fifos','group_command_nesting','rl_done','rl_readline_state','rl_point','rl_end','rl_line_buffer_len']}
  need(values['interactive']==values['interactive_shell']==1,'Only interactive top-level Bash is admitted')
  zeros=['executing_builtin','executing_command_builtin','funcnest','parse_and_execute_level','running_trap','sourcelevel','subshell_environment','subshell_level','variable_context','reading_shell_script','loop_level','interrupt_execution','retain_fifos','group_command_nesting']
  need(all(values[n]==0 for n in zeros),'Active Bash script/function/loop/eval/trap: '+','.join(n for n in zeros if values[n]!=0))
  context=scalar('shell_variables',False);need(context and context==scalar('global_variables',False),'Bash has a non-global active variable context');need(int.from_bytes(memory.read(context+8,4),'little')==0,'Bash context scope is not global')
  line=scalar('rl_line_buffer',False);need(line and line==scalar('the_line',False),'Readline return-buffer alias is inconsistent')
  need(0<=values['rl_point']<=values['rl_end']<values['rl_line_buffer_len']<=16*1024*1024,'Readline cursor/buffer bounds are invalid');need(memory.read(line+values['rl_end'],1)==b'\0','Readline line is not terminated at rl_end')
  raw=Path('/proc/%d/syscall'%pid).read_text().split();syscall=int(raw[0])if raw and raw[0].lstrip('-').isdigit()else None
  if values['executing']==0:
   need(values['waiting_for_child']==0 and values['rl_done']==0 and (syscall in [0,23,270,271] or(pre_resume and syscall==-1)),'Bash is not at a native Readline input boundary')
   need(values['rl_readline_state']&0x8 and not values['rl_readline_state']&(0x80000|0x2000000),'Unsupported Readline callback/completed state')
   kind='readline_prompt'
  else:
   need(values['executing']==1 and values['waiting_for_child']==1 and values['rl_done']==1 and(syscall==61 or(pre_resume and syscall==-1)),'Bash is not in a native foreground child wait')
   command=scalar('currently_executing_command',False);need(command and field(command,'command','type')==4 and field(command,'command','redirects')==0 and field(command,'command','flags')==0,'Only a simple unredirected foreground command is admitted')
   simple=field(command,'command','value');need(simple and field(simple,'simple','redirects')==0,'Foreground command has redirects')
   kind='foreground_child_wait'
  return {'pid':pid,'kind':kind,'syscall':syscall,'partial_line_bytes':values['rl_end']if kind=='readline_prompt'else 0,'readline_return_buffer_alias_equal':True,'top_level_context_verified':True,'no_inferior_calls':True,'pre_resume_boundary_admitted':bool(pre_resume and syscall==-1)}
 finally:memory.close()
def admit(rows, *, pre_resume=False):
 bypid={r['pid']:r for r in rows};need(len(bypid)==len(rows),'Duplicate application PID');children={pid:[]for pid in bypid}
 for row in rows:
  if row['ppid']in children:children[row['ppid']].append(row['pid'])
 reports={r['pid']:inspect(r['pid'],pre_resume=pre_resume)for r in rows if r['exe']=='/usr/bin/bash'}
 def descendant_groups(pid):
  seen=set();todo=[pid];groups=set()
  while todo:
   current=todo.pop();need(current not in seen,'Application parent cycle');seen.add(current);groups.add(bypid[current]['pgid']);todo.extend(children[current])
  return groups
 for pid,report in reports.items():
  row=bypid[pid];need(row['tty_nr']!=0,'Interactive Bash has no controlling terminal')
  if report['kind']=='readline_prompt':need(not children[pid]and row['tpgid']==row['pgid'],'Idle Bash has a child or lacks terminal foreground')
  else:
   need(len(children[pid])==1,'Waiting Bash must have exactly one admitted child');child=children[pid][0];other=bypid[child];need(other['exe']in ['/usr/bin/bash','/usr/bin/nano'],'Waiting Bash child is outside the bounded profile');need(other['sid']==row['sid']and other['tty_nr']==row['tty_nr'],'Foreground child session/tty differs');need(row['tpgid']in descendant_groups(child),'Waiting child subtree does not own terminal foreground');report['child_pid']=child
 return {'status':'BOUNDED_NATIVE_BASH_ADMISSION_PASS','bash_count':len(reports),'prompt_count':sum(r['kind']=='readline_prompt'for r in reports.values()),'waiting_count':sum(r['kind']=='foreground_child_wait'for r in reports.values()),'processes':list(reports.values()),'partial_lines_supported':True,'pre_resume_phase':pre_resume,'arbitrary_running_shell_scripts_admitted':False,'source_user_text_printed':False}
