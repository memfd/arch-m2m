"""GDB target-only native hydration. Loaded only for a fresh guarded target."""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import struct
import sys
import traceback
import gdb

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
from semantic.adapters.tmux.exporter import Exporter, SESSION_SCALARS, WINDOW_SCALARS, PANE_SCALARS, SCREEN_SCALARS
from semantic.adapters.tmux.memory import TypedReader, require
from semantic.adapters.tmux.state import unblob, command_text
from semantic.adapters.tmux.validation import validate

request_path = Path(os.environ['TMUX_SEMANTIC_REQUEST'])
request = json.loads(request_path.read_text())
state = json.loads(Path(request['state_file']).read_text())
validate(state)
profile = json.loads((HERE / 'profile38.json').read_text())
pid = request['pid']; proc = Path('/proc/%d' % pid)
report_path = Path(request['report'])
report = {'status': 'STARTING', 'source_commands_executed': False}
attached = False; handle = 0; api = 0; result = 0; temporary = []; error = None

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def identity():
    require(request['fresh_target'] is True, 'Target is not fresh')
    require(not select.select([request['pidfd']], [], [], 0)[0], 'Pinned target has exited')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == request['boot_id'], 'Target boot differs')
    require(proc.joinpath('stat').read_text().rsplit(')', 1)[1].split()[19] == request['start_ticks'], 'Target start identity differs')
    require(os.readlink(proc / 'ns/pid') == request['pid_namespace'], 'Target PID namespace differs')
    require(sha(proc / 'exe') == profile['elf_sha256'], 'Target tmux ELF differs')
    require(sha(request['debug_file']) == profile['debug_sha256'], 'Target tmux DWARF differs')
    require(sha(request['helper']) == request['helper_sha256'], 'Native helper changed')


def number(expression):
    return int(gdb.parse_and_eval(expression))

def call(name, *arguments, returns='long long'):
    expression = name + '(' + ','.join(str(arg) for arg in arguments) + ')'
    return number('(%s)%s' % (returns, expression))

def void(name, *arguments):
    gdb.execute('call (void)' + name + '(' + ','.join(str(arg) for arg in arguments) + ')', to_string=True)

def ptr(value): return '(void *)%d' % value

def obj(typ, address): return '((struct %s *)%d)' % (typ, address)

def get(typ, address, field): return number(obj(typ, address) + '->' + field)

def address(typ, value, field): return number('(void *)&' + obj(typ, value) + '->' + field)

def setv(typ, value, field, data):
    gdb.execute('set ' + obj(typ, value) + '->' + field + '=' + str(data), to_string=True)

def global_set(name, data): gdb.execute('set ' + name + '=' + str(data), to_string=True)

def alloc(data, persistent=False):
    if data is None: return 0
    value = call('malloc', len(data) + 1, returns='void *')
    require(value, 'Native malloc failed')
    inferior.write_memory(value, data + b'\0')
    if not persistent: temporary.append(value)
    return value

def cstr(data): return '(char *)%d' % alloc(data)

def free(value):
    if value: void('free', ptr(value))

def replace(typ, value, field, data):
    old = get(typ, value, field)
    setv(typ, value, field, ptr(alloc(data, True)))
    free(old)

def cell(where, value):
    raw = bytearray(56); data = unblob(value['data']);raw[:len(data)] = data
    raw[32:35] = bytes([value['have'], len(data), value['width']])
    struct.pack_into('<H', raw, 36, value['attr']);raw[38] = value['flags']
    struct.pack_into('<iiiI', raw, 40, value['fg'], value['bg'], value['us'], 0)
    inferior.write_memory(where, raw)

def utf8(where, value):
    raw = bytearray(35);data=unblob(value['data']);raw[:len(data)]=data
    raw[32:35]=bytes([value['have'], value['size'], value['width']]);inferior.write_memory(where, raw)

def tree(root, typ, entry):
    if not root:return []
    return tree(get(typ,root,entry+'.rbe_left'),typ,entry)+[root]+tree(get(typ,root,entry+'.rbe_right'),typ,entry)

def queue(typ, owner, head, nodetype, nodes, entry):
    setv(typ,owner,head+'.tqh_first',ptr(nodes[0] if nodes else 0))
    previous=address(typ,owner,head+'.tqh_first')
    for index,node in enumerate(nodes):
        setv(nodetype,node,entry+'.tqe_prev',ptr(previous))
        setv(nodetype,node,entry+'.tqe_next',ptr(nodes[index+1] if index+1<len(nodes)else 0))
        previous=address(nodetype,node,entry+'.tqe_next')
    setv(typ,owner,head+'.tqh_last',ptr(previous))

def retree(global_name, typ, entry):
    root=number('(void *)'+global_name+'.rbh_root');nodes=tree(root,typ,entry)
    links={node:[get(typ,node,entry+'.'+field)for field in ['rbe_left','rbe_right','rbe_parent','rbe_color']]for node in nodes}
    mapping=dict(zip(nodes,sorted(nodes,key=lambda node:get(typ,node,'id'))));mapping[0]=0
    for old,new in mapping.items():
        if old:
            left,right,parent,colour=links[old]
            for field,value in [('rbe_left',ptr(mapping[left])),('rbe_right',ptr(mapping[right])),('rbe_parent',ptr(mapping[parent])),('rbe_color',colour)]:setv(typ,new,entry+'.'+field,value)
    global_set(global_name+'.rbh_root',ptr(mapping[root]))

class GdbMemory:
    def __init__(self,bias): self.bias=bias
    def read(self,where,size):return bytes(inferior.read_memory(where,size)) if size else b''
    def cstring(self,where,limit=16*1024*1024):
        if not where:return None
        result=bytearray()
        while len(result)<=limit:
            # Avoid crossing the edge of an allocation's readable mapping.
            end=next(int(line.split()[0].split('-')[1],16)for line in (proc/'maps').read_text().splitlines()if int(line.split()[0].split('-')[0],16)<=where<int(line.split()[0].split('-')[1],16))
            part=self.read(where,min(256,end-where,limit+1-len(result)));at=part.find(b'\0')
            if at>=0:return bytes(result)+part[:at]
            result.extend(part);where+=len(part)
        raise ValueError('Native CString bound')

try:
    identity()
    gdb.execute('set pagination off');gdb.execute('set auto-load off');gdb.execute('set debuginfod enabled off')
    gdb.execute('set confirm off');gdb.execute('set print elements 0')
    gdb.execute('attach %d'%pid,to_string=True);attached=True;identity();inferior=gdb.selected_inferior()
    maps=(proc/'maps').read_text();exe=os.stat(proc/'exe')
    bases=[int(line.split()[0].split('-')[0],16)for line in maps.splitlines()if line.split()[2]=='00000000'and int(line.split()[4])==exe.st_ino]
    require(len(bases)==1,'Target ELF base ambiguous');bias=bases[0]
    debug=request['debug_file'];require('"'not in debug and '\n'not in debug,'Unsupported debug filename')
    gdb.execute('symbol-file -o %d "%s"'%(bias,debug),to_string=True)
    for typ in ['grid','grid_line','grid_cell','screen','window','window_pane','session','options_entry','args_value','cmd']:
        require(gdb.lookup_type('struct '+typ).sizeof==profile['types'][typ]['size'],'Target DWARF size differs: '+typ)
    reader=TypedReader(GdbMemory(bias),profile)
    process_resources=request.get('process_resources')
    if process_resources is not None:
        require(call('chdir',cstr(unblob(process_resources['cwd'])),returns='int')==0,'Target tmux CWD is unavailable')
        call('umask',process_resources['umask'],returns='unsigned int')
    native_export=Exporter(reader)
    objects=state['objects'];mapping=request['mapping'];refs={}
    for plural,typ,glob,entry in [('sessions','session','sessions','entry'),('windows','window','windows','entry'),('panes','window_pane','all_window_panes','tree_entry')]:
        found={get(typ,node,'id'):node for node in tree(number('(void *)'+glob+'.rbh_root'),typ,entry)}
        require(set(found)==set(mapping[plural].values()),'Fresh topology differs')
        for ref,native_id in mapping[plural].items():refs[ref]=found[native_id]
    for ref in state['panes']:
        pane=refs[ref];require(not get('window_pane',pane,'modes.tqh_first'),'Target pane mode is active')
        bev=get('window_pane',pane,'event');parser=get('window_pane',pane,'ictx')
        for buffer in [call('bufferevent_get_input',ptr(bev),returns='void *'),call('bufferevent_get_output',ptr(bev),returns='void *'),get('input_ctx',parser,'since_ground')]:
            require(call('evbuffer_get_length',ptr(buffer),returns='unsigned long')==0,'Target producer output must be drained before import')
    for plural,typ,fields in [('sessions','session',['lock_timer']),('windows','window',['name_event','alerts_timer','offset_timer']),('panes','window_pane',['resize_timer','sync_timer','sb_auto_timer'])]:
        for ref in state[plural]:
            for field in fields:
                event=address(typ,refs[ref],field)
                if call('event_get_callback',ptr(event),returns='void *'):call('event_del',ptr(event),returns='int')
    for ref in state['panes']:
        parser=get('window_pane',refs[ref],'ictx')
        for field in ['ground_timer','request_timer']:call('event_del',ptr(address('input_ctx',parser,field)),returns='int')

    # Persistent grids are created exclusively through stock constructors/setters.
    handle=call('dlopen',cstr(os.fsencode(request['helper'])),2,returns='void *');require(handle,'Native helper dlopen failed')
    api=call('malloc',32,returns='void *');inferior.write_memory(api,struct.pack('<4Q',*[number('(void *)&'+name)for name in ['screen_init','screen_free','grid_set_cell','grid_get_cell']]))
    result=call('calloc',1,48,returns='void *');loader=call('dlsym',ptr(handle),cstr(b'semantic_tmux38_import'),returns='void *')
    rc=number('((int (*)(char *,void *,void *))%d)(%s,%s,%s)'%(loader,cstr(os.fsencode(request['grid_binary'])),ptr(api),ptr(result)))
    grid_result_raw=bytes(inferior.read_memory(result,48));status,grid_count,failed_grid,failed_row,failed_cell,_=struct.unpack_from('<6I',grid_result_raw)
    require(rc==0 and status==0,'Native grid import failed at %d/%d/%d'%(failed_grid,failed_row,failed_cell))
    grid_vector=struct.unpack_from('<Q',grid_result_raw,40)[0]
    require(grid_count==len(request['grid_order']),'Native grid count mismatch')
    grids=dict(zip(request['grid_order'],struct.unpack('<%dQ'%grid_count,bytes(inferior.read_memory(grid_vector,grid_count*8)))))
    destroy=call('dlsym',ptr(handle),cstr(b'semantic_tmux38_free_grid'),returns='void *')
    screens={}
    for ref in state['panes']:
        pane=objects[ref]
        screens[pane['base']]=address('window_pane',refs[ref],'base')
        screens[pane['status_screen']]=address('window_pane',refs[ref],'status_screen')
    for ref in state['screens']:
        source=objects[ref];screen=screens[ref]
        if get('screen',screen,'write_list'):
            void('screen_write_free_list',ptr(screen));setv('screen',screen,'write_list',0)
        for field in ['grid','saved_grid']:
            old=get('screen',screen,field);new=grids[source[field]] if source[field]else 0
            setv('screen',screen,field,ptr(new))
            if old:gdb.execute('call ((void (*)(void *,void *))%d)(%s,%s)'%(destroy,ptr(old),ptr(api)),to_string=True)
        for field in SCREEN_SCALARS:setv('screen',screen,field,source[field])
        for field in ['title','path']:replace('screen',screen,field,unblob(source[field]))
        replace('screen',screen,'tabs',unblob(source['tabs']));cell(address('screen',screen,'saved_cell'),source['saved_cell'])
        for field,value in source['progress_bar'].items():setv('screen',screen,'progress_bar.'+field,value)
        hyperlinks=get('screen',screen,'hyperlinks')
        require(hyperlinks or source['hyperlinks_next_inner'] is None,'Native hyperlink owner absent')
        if hyperlinks:setv('hyperlinks',hyperlinks,'next_inner',source['hyperlinks_next_inner'])
        old=get('screen',screen,'sel');free(old);selection=source['selection']
        selected=call('calloc',1,gdb.lookup_type('struct screen_sel').sizeof,returns='void *')if selection else 0
        setv('screen',screen,'sel',ptr(selected))
        if selection:
            for field,value in selection.items():
                if field!='cell':setv('screen_sel',selected,field,value)
            cell(address('screen_sel',selected,'cell'),selection['cell'])
        old=get('screen',screen,'titles')
        if old:
            node=number('*(unsigned long long *)%d'%old)
            while node:
                following=get('screen_title_entry',node,'entry.tqe_next');free(get('screen_title_entry',node,'text'));free(node);node=following
            free(old)
        title_nodes=[]
        for value in source['title_stack']:
            node=call('calloc',1,gdb.lookup_type('struct screen_title_entry').sizeof,returns='void *');setv('screen_title_entry',node,'text',ptr(alloc(unblob(value),True)));title_nodes.append(node)
        head=call('calloc',1,16,returns='void *')if title_nodes else 0
        if head:
            previous=head
            for i,node in enumerate(title_nodes):
                setv('screen_title_entry',node,'entry.tqe_prev',ptr(previous));setv('screen_title_entry',node,'entry.tqe_next',ptr(title_nodes[i+1]if i+1<len(title_nodes)else 0));previous=address('screen_title_entry',node,'entry.tqe_next')
            inferior.write_memory(head,struct.pack('<QQ',title_nodes[0],previous))
        setv('screen',screen,'titles',ptr(head));setv('screen',screen,'ntitles',len(title_nodes))

    # Assign source logical IDs, rebuild native RB topology, and preserve native resources.
    for plural,typ,glob,entry in [('sessions','session','sessions','entry'),('windows','window','windows','entry'),('panes','window_pane','all_window_panes','tree_entry')]:
        for ref in state[plural]:setv(typ,refs[ref],'id',objects[ref]['native_id'])
        if plural!='sessions':retree(glob,typ,entry)
    winlinks={}
    for ref in state['sessions']:
        source=objects[ref];session=refs[ref]
        for field in SESSION_SCALARS:setv('session',session,field,source[field])
        replace('session',session,'cwd',unblob(source['cwd']))
        for field in ['creation_time','last_attached_time','activity_time','last_activity_time']:
            for key,value in source[field].items():setv('session',session,field+'.'+key,value)
        links={get('winlink',node,'idx'):node for node in tree(get('session',session,'windows.rbh_root'),'winlink','entry')};winlinks[ref]=links
        require(set(links)=={link['index']for link in source['links']},'Native window link indices differ')
        for link in source['links']:
            require(get('winlink',links[link['index']],'window')==refs[link['window']],'Native shared window differs')
            setv('winlink',links[link['index']],'flags',link['flags'])
        setv('session',session,'curw',ptr(links[source['current']]))
        queue('session',session,'lastw','winlink',[links[index]for index in source['last']],'sentry')
        old=get('session',session,'tio');free(old);tio=source['termios']
        new=call('calloc',1,gdb.lookup_type('struct termios').sizeof,returns='void *')if tio else 0
        setv('session',session,'tio',ptr(new))
        if tio:
            for field,value in tio.items():
                if field=='c_cc':inferior.write_memory(address('termios',new,field),unblob(value))
                else:setv('termios',new,field,value)

    def layout(pointer,ref):
        source=objects[ref]
        require(get('layout_cell',pointer,'type')==source['type'],'Native layout shape differs')
        for field,value in source['geometry'].items():setv('layout_cell',pointer,'g.'+field,value)
        pane=refs[source['pane']]if source['pane']else 0;setv('layout_cell',pointer,'wp',ptr(pane))
        if pane:setv('window_pane',pane,'layout_cell',ptr(pointer))
        children=[];node=get('layout_cell',pointer,'cells.tqh_first')
        while node:children.append(node);node=get('layout_cell',node,'entry.tqe_next')
        require(len(children)==len(source['children']),'Native layout child count differs')
        for child,childref in zip(children,source['children']):layout(child,childref)

    for ref in state['windows']:
        source=objects[ref];window=refs[ref]
        layout(get('window',window,'layout_root'),source['layout'])
        for field in WINDOW_SCALARS:setv('window',window,field,source[field])
        replace('window',window,'name',unblob(source['name']));replace('window',window,'old_layout',unblob(source['old_layout']))
        setv('window',window,'active',ptr(refs[source['active']]));setv('window',window,'latest',0)
        for field,entry in [('panes','entry'),('last_panes','sentry'),('z_index','zentry')]:queue('window',window,field,'window_pane',[refs[item]for item in source[field]],entry)
        for field in ['name_time','activity_time','creation_time']:
            for key,value in source[field].items():setv('window',window,field+'.'+key,value)
        for field in ['inside_cell','outside_cell']:cell(address('window',window,field),source[field])
    for ref in state['panes']:
        source=objects[ref];pane=refs[ref]
        for field in PANE_SCALARS:setv('window_pane',pane,field,source[field])
        for field in ['shell','cwd','searchstr']:replace('window_pane',pane,field,unblob(source[field]))
        old=get('window_pane',pane,'argv');argc=get('window_pane',pane,'argc')
        for i in range(argc):free(number('((char **)%d)[%d]'%(old,i)))
        free(old);argv=[alloc(unblob(item),True)for item in source['argv']]
        array=alloc(struct.pack('<%dQ'%(len(argv)+1),*argv,0),True)if argv else 0
        setv('window_pane',pane,'argv',ptr(array));setv('window_pane',pane,'argc',len(argv))
        for field in ['cached_gc','cached_active_gc','border_gc','active_border_gc']:cell(address('window_pane',pane,field),source[field])
        for field,value in source['offsets'].items():setv('window_pane',pane,field+'.used',value)
        for field in ['fg','bg']:setv('window_pane',pane,'palette.'+field,source['palette'][field])
        for field in ['palette','default_palette']:
            value=source['palette'][field];old=get('window_pane',pane,'palette.'+field);free(old)
            setv('window_pane',pane,'palette.'+field,ptr(alloc(struct.pack('<256i',*value),True)if value else 0))
        parser=get('window_pane',pane,'ictx');data=source['parser']
        for field in ['old_cx','old_cy','old_mode','input_end','utf8started','ch','flags']:setv('input_ctx',parser,field,data[field])
        for field in ['cell','old_cell']:
            target=address('input_ctx',parser,field)
            for setting in ['set','g0set','g1set']:setv('input_cell',target,setting,data[field][setting])
            cell(address('input_cell',target,'cell'),data[field]['cell'])
        for field in ['utf8data','last']:utf8(address('input_ctx',parser,field),data[field])
        setv('window_pane',pane,'screen',ptr(screens[source['active_screen']]))

    # Construct paste buffers while target hook tables still contain only stock defaults.
    old=reader.tree(reader.global_pointer('paste_by_name'),'paste_buffer','name_entry')
    for buffer in old:void('paste_free',ptr(buffer))
    for source in state['paste_buffers']:
        data=unblob(source['data']);rc=call('paste_set',ptr(alloc(data,True)),len(data),cstr(unblob(source['name'])),0,returns='int');require(rc==0,'Native paste buffer constructor failed')
    for pointer in reader.tree(reader.global_pointer('paste_by_name'),'paste_buffer','name_entry'):
        name=reader.string(pointer,'paste_buffer','name');source=next(row for row in state['paste_buffers']if unblob(row['name'])==name)
        setv('paste_buffer',pointer,'automatic',source['automatic']);setv('paste_buffer',pointer,'created',source['created'])
        # Native insertion order is monotone and identical to the serialized order.
        setv('paste_buffer',pointer,'order',source['order'])

    # Environments use native allocation/tree insertion and do not evaluate values.
    environments={}
    for ref,source in objects.items():
        if source['kind']!='environment':continue
        environment=call('calloc',1,gdb.lookup_type('struct environ').sizeof,returns='void *');environments[ref]=environment
        for entry in source['entries']:
            value=unblob(entry['value'])
            if value is None:void('environ_clear',ptr(environment),cstr(unblob(entry['name'])))
            else:void('environ_set',ptr(environment),cstr(unblob(entry['name'])),entry['flags'],cstr(b'%s'),cstr(value))
    old=number('(void *)global_environ');global_set('global_environ',ptr(environments[state['global_environment']]));void('environ_free',ptr(old))
    for ref in state['sessions']:
        old=get('session',refs[ref],'environ');setv('session',refs[ref],'environ',ptr(environments[objects[ref]['environment']]));void('environ_free',ptr(old))

    key_scratch=alloc(bytes(35));key_result=alloc(bytes(4))
    def native_key(value):
        if value['kind']=='code':code=value['code']
        elif value['kind']=='literal':code=unblob(value['data'])[0]
        else:
            data=unblob(value['data']);raw=bytearray(35);raw[:len(data)]=data;raw[32:35]=bytes([len(data),len(data),value['width']]);inferior.write_memory(key_scratch,raw)
            require(call('utf8_from_data',ptr(key_scratch),ptr(key_result),returns='int')==1,'Native UTF8 key encoding failed')
            code=struct.unpack('<I',bytes(inferior.read_memory(key_result,4)))[0]
        return code|value['modifiers']|value['flags']

    # Command parsing creates dormant native ASTs. Nothing is submitted to cmdq.
    parse_input=alloc(bytes(gdb.lookup_type('struct cmd_parse_input').sizeof))
    max_group=0
    def restore_command_meta(pointer,commands):
        global max_group
        require(pointer or commands is None,'Command owner has no native list')
        if commands is None:return
        if commands:
            setv('cmd_list',pointer,'group',commands[0]['list_group']);max_group=max(max_group,commands[0]['list_group'])
        nodes=reader.queue(reader.ptr(get('cmd_list',pointer,'list')),'cmd','qentry')
        require(len(nodes)==len(commands),'Parsed native command count differs')
        for node,source in zip(nodes,commands):
            setv('cmd',node,'group',source['group']);max_group=max(max_group,source['group'])
            setv('cmd',node,'parse_flags',source['parse_flags']);setv('cmd',node,'line',source['line']);replace('cmd',node,'file',unblob(source['file']))
            args=get('cmd',node,'args');native_flags={get('args_entry',n,'flag'):n for n in reader.tree(get('args',args,'tree.rbh_root'),'args_entry','entry')}
            def nested(value,target):
                if 'commands'in value:restore_command_meta(get('args_value',target,'cmdlist'),value['commands'])
            for flag in source['flags']:
                f=native_flags[flag['flag']];setv('args_entry',f,'flags',flag['flags']);setv('args_entry',f,'count',flag['count'])
                values=reader.queue(get('args_entry',f,'values.tqh_first'),'args_value','entry');require(len(values)==len(flag['values']),'Parsed flag value count differs')
                for val,target in zip(flag['values'],values):nested(val,target)
            first=get('args',args,'values');require(get('args',args,'count')==len(source['arguments']),'Parsed argument count differs')
            for i,val in enumerate(source['arguments']):nested(val,first+i*gdb.lookup_type('struct args_value').sizeof)
    def parse(commands):
        if commands is None:return 0
        if not commands:return call('cmd_list_new',returns='void *')
        data=command_text(commands);inferior.write_memory(parse_input,bytes(gdb.lookup_type('struct cmd_parse_input').sizeof))
        parsed=call('cmd_parse_from_buffer',cstr(data),len(data),ptr(parse_input),returns='void *')
        require(get('cmd_parse_result',parsed,'status')==1,'Native command parse failed')
        result=get('cmd_parse_result',parsed,'cmdlist');require(result,'Native parser returned no list');restore_command_meta(result,commands);return result

    # Keep package-owned default binding objects; replace only current bindings.
    native_tables={reader.string(node,'key_table','name'):node for node in reader.tree(reader.global_pointer('key_tables'),'key_table','entry')}
    wanted={unblob(table['name'])for table in state['key_tables']}
    for name in set(native_tables)-wanted:void('key_bindings_remove_table',cstr(name))
    for table in state['key_tables']:
        name=unblob(table['name']);tp=call('key_bindings_get_table',cstr(name),1,returns='void *')
        native_defaults=[]
        for node in reader.tree(get('key_table',tp,'default_key_bindings.rbh_root'),'key_binding','entry'):
            native_defaults.append({'key':native_export.key(get('key_binding',node,'key')),'flags':get('key_binding',node,'flags'),
                                    'note':native_export.string(node,'key_binding','note'),'commands':native_export.commands(get('key_binding',node,'cmdlist'))})
        native_defaults.sort(key=lambda entry:json.dumps(entry['key'],sort_keys=True))
        require(native_defaults==table['default_key_bindings'],'Source package default bindings differ from the native target')
        for node in list(reader.tree(get('key_table',tp,'key_bindings.rbh_root'),'key_binding','entry')):void('key_bindings_remove',cstr(name),str(get('key_binding',node,'key'))+'ULL')
        for entry in table['key_bindings']:
            commands=parse(entry['commands']);note=unblob(entry['note'])
            void('key_bindings_add',cstr(name),str(native_key(entry['key']))+'ULL',0 if note is None else cstr(note),entry['flags'],ptr(commands))

    # Options are populated after construction and paste events have completed.
    owners={ref:number('(void *)'+name)for name,ref in state['global_options'].items()}
    for plural,typ in [('sessions','session'),('windows','window'),('panes','window_pane')]:
        for ref in state[plural]:owners[objects[ref]['options']]=get(typ,refs[ref],'options')
    table={};entry=gdb.parse_and_eval('&options_table[0]');index=0
    while int(entry[index]['name']):table[reader.mem.cstring(int(entry[index]['name']))]=int(entry[index].address);index+=1
    for ref,owner in owners.items():
        source=objects[ref];wanted={unblob(item['name'])for item in source['entries']}
        for old in list(reader.tree(get('options',owner,'tree.rbh_root'),'options_entry','entry')):
            if reader.string(old,'options_entry','name')not in wanted:void('options_remove',ptr(old))
        for item in source['entries']:
            name=unblob(item['name']);entry=call('options_get_only',ptr(owner),cstr(name),returns='void *')
            if item['user_defined']:
                require(item['type']==0 and 'value'in item,'Unsupported user option shape')
                entry=call('options_set_string',ptr(owner),cstr(name),0,cstr(b'%s'),cstr(unblob(item['value']['string'])),returns='void *')
            else:
                require(name in table and get('options_table_entry',table[name],'type')==item['type'],'Native option type differs')
                if not entry:entry=call('options_default',ptr(owner),ptr(table[name]),returns='void *')
                def option_bytes(value):
                    if item['type']==0:return unblob(value['string'])
                    if item['type']==6:return command_text(value['commands'])
                    if item['type']==2:raise ValueError('Key option arrays require a dedicated target setter')
                    return str(value['number']).encode('ascii')
                if 'array'in item:
                    void('options_array_clear',ptr(entry))
                    for value in item['array']:
                        rc=call('options_array_set',ptr(entry),cstr(unblob(value['key'])),cstr(option_bytes(value['value'])),0,0,returns='int');require(rc==0,'Native option array assignment failed')
                        if item['type']==6:
                            nodes=reader.tree(get('options_entry',entry,'value.array.rbh_root'),'options_array_item','entry')
                            selected=next(node for node in nodes if reader.string(node,'options_array_item','key')==unblob(value['key']))
                            commands=value['value']['commands'];current=get('options_array_item',selected,'value.cmdlist')
                            if commands is None:
                                if current:void('cmd_list_free',ptr(current))
                                setv('options_array_item',selected,'value.cmdlist',0)
                            else:
                                if not current:
                                    current=call('cmd_list_new',returns='void *');setv('options_array_item',selected,'value.cmdlist',ptr(current))
                                restore_command_meta(current,commands)
                elif item['type']==0:
                    call('options_set_string',ptr(owner),cstr(name),0,cstr(b'%s'),cstr(unblob(item['value']['string'])),returns='void *')
                elif item['type']==6:
                    old=get('options_entry',entry,'value.cmdlist');setv('options_entry',entry,'value.cmdlist',ptr(parse(item['value']['commands'])))
                    if old:void('cmd_list_free',ptr(old))
                else:
                    value=native_key(item['value']['key'])if item['type']==2 else item['value']['number']
                    setv('options_entry',entry,'value.number',str(value)+'ULL'if item['type']==2 else value)
            setv('options_entry',entry,'cached',0);setv('options_entry',entry,'fire_count',item['fire_count']);setv('options_entry',entry,'fire_time',item['fire_time'])
        setv('options',owner,'parent',ptr(owners[source['parent']]if source['parent']else 0))

    # Prompt history and diagnostics are data, never executable input.
    for index,values in enumerate(state['prompt_history']):
        old=reader.ptr(reader.global_address('prompt_hlist')+8*index);count=struct.unpack('<I',reader.mem.read(reader.global_address('prompt_hsize')+4*index,4))[0]
        for i in range(count):free(reader.ptr(old+8*i))
        free(old);strings=[alloc(unblob(value),True)for value in values]
        new=alloc(struct.pack('<%dQ'%len(strings),*strings),True)if strings else 0
        inferior.write_memory(reader.global_address('prompt_hlist')+8*index,struct.pack('<Q',new));inferior.write_memory(reader.global_address('prompt_hsize')+4*index,struct.pack('<I',len(strings)))
    node=number('(void *)message_log.tqh_first')
    while node:
        following=get('message_entry',node,'entry.tqe_next');free(get('message_entry',node,'msg'));free(node);node=following
    global_set('message_log.tqh_first',0);global_set('message_log.tqh_last','&message_log.tqh_first')
    for source in state['messages']:
        void('server_add_message',cstr(b'%s'),cstr(unblob(source['data'])))
        node=number('(void *)message_log.tqh_first')
        while get('message_entry',node,'entry.tqe_next'):node=get('message_entry',node,'entry.tqe_next')
        setv('message_entry',node,'msg_num',source['number'])
        for field,value in source['time'].items():setv('message_entry',node,'msg_time.'+field,value)
    for name,value in state['counters'].items():inferior.write_memory(reader.global_address(name),struct.pack('<I',value))
    next_group=profile['symbols']['cmd_list_next_group.lto_priv.0']['rva']+bias
    current=struct.unpack('<I',reader.mem.read(next_group,4))[0];inferior.write_memory(next_group,struct.pack('<I',max(current,max_group+1)))
    old=number('(void *)cfg_files');count=number('cfg_nfiles')
    for i in range(count):free(reader.ptr(old+8*i))
    free(old);values=[alloc(unblob(value),True)for value in state['configuration_files']]
    global_set('cfg_files',ptr(alloc(struct.pack('<%dQ'%(len(values)+1),*values,0),True)));global_set('cfg_nfiles',len(values))
    inferior.write_memory(reader.global_address('start_time'),struct.pack('<qq',state['start_time']['tv_sec'],state['start_time']['tv_usec']))

    # Independent graph readback and stock-getter grid readback before any CLI.
    process_refs={item['pane_pid']:item['process']for item in mapping['spawned']}
    tty_refs={os.fsencode(item['pane_tty']):item['pty']for item in mapping['spawned']}
    exporter=Exporter(reader,lambda value:process_refs[value],lambda value:tty_refs[value])
    actual=exporter.export();expected={key:value for key,value in state.items()if key!='grid_payload'}
    if actual!=expected:
        differences=[]
        def walk(a,b,path=''):
            if type(a)is not type(b):differences.append(path);return
            if isinstance(a,dict):
                if set(a)!=set(b):differences.append(path+'.keys')
                for key in set(a)&set(b):walk(a[key],b[key],path+'.'+str(key))
            elif isinstance(a,list):
                if len(a)!=len(b):differences.append(path+'.length')
                for i,(x,y)in enumerate(zip(a,b)):walk(x,y,path+'[%d]'%i)
            elif a!=b:differences.append(path)
        walk(actual,expected);report['graph_differences']=differences[:100]
        raise ValueError('Independent native graph readback differs')
    getter=call('dlsym',ptr(handle),cstr(b'semantic_tmux38_export'),returns='void *')
    rc=number('((int (*)(char *,void *,void *))%d)(%s,%s,%s)'%(getter,cstr(os.fsencode(request['native_grid_readback'])),ptr(api),ptr(result)))
    require(rc==0,'Native grid getter export failed')
    report.update(status='PASS',graph_equal=True,grids=grid_count,grid_rows=struct.unpack_from('<Q',grid_result_raw,24)[0],
                  grid_cells=struct.unpack_from('<Q',grid_result_raw,32)[0],logical_resource_mapping=mapping['spawned'])
except BaseException as exc:
    error=exc;report.update(status='FAIL',error_type=type(exc).__name__,error=str(exc),traceback=traceback.format_exc())
finally:
    if attached:
        try:
            if result:
                vector=struct.unpack('<Q',bytes(inferior.read_memory(result+40,8)))[0];free(vector)
            free(result);free(api)
            for value in reversed(temporary):free(value)
            if handle:report['dlclose_returncode']=call('dlclose',ptr(handle),returns='int')
            report['helper_unmapped']=request['helper']not in (proc/'maps').read_text()
        except BaseException as cleanup:
            report['cleanup_error']=type(cleanup).__name__;report['status']='FAIL'
        gdb.execute('detach',to_string=True)
    report_path.write_text(json.dumps(report,indent=2)+'\n');report_path.chmod(0o600)
if error:raise error
require(report.get('helper_unmapped')is True and report.get('status')=='PASS','Native import did not complete cleanly')
