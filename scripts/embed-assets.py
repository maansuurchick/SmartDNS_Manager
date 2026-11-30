import pathlib,sys
root=pathlib.Path(__file__).resolve().parents[1]
out=pathlib.Path(sys.argv[1]);version=sys.argv[2]
files=list((root/'manager/web').glob('*'));text=['#include <stddef.h>','#include <string.h>']
assets=[]
for i,p in enumerate(files):
 if not p.is_file():continue
 data=p.read_bytes().replace(b'{{MANAGER_VERSION}}',version.encode())
 name='asset_'+str(i);text += ['static const unsigned char '+name+'[] = {']
 for j in range(0,len(data),24):text.append(','.join(str(n) for n in data[j:j+24])+',')
 text.append('};');mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'application/javascript; charset=utf-8'}.get(p.suffix,'application/octet-stream');assets.append((p.name,name,len(data),mime))
text.append('const unsigned char *m_asset(const char *name,size_t *size,const char **type) {')
for path,name,length,mime in assets:text.append('if(!strcmp(name,"'+path+'")){*size='+str(length)+';*type="'+mime+'";return '+name+';}')
text+=['return NULL;','}']
data=(root/'manager/default.json').read_bytes();text.append('const unsigned char smartdns_default_config[] = {')
for j in range(0,len(data),24):text.append(','.join(str(n) for n in data[j:j+24])+',')
text+=['};','const size_t smartdns_default_config_size = '+str(len(data))+';'];out.write_text('\n'.join(text)+'\n',encoding='ascii')
