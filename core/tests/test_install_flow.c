/* SPDX-License-Identifier: MIT */
/* No router/filesystem/network mutations: exercise the installer's real flow. */
#define m_exec_env fake_exec_env
#define m_exec fake_exec
#define m_dns fake_dns
#define access fake_access
#define getifaddrs fake_getifaddrs
#define freeifaddrs fake_freeifaddrs
#include "../../manager/src/install.c"
#undef m_exec
#undef m_exec_env
#undef m_dns
#undef access
#undef getifaddrs
#undef freeifaddrs
#include <assert.h>

static bool alive=true,registered=false,https_on=true,tls_on=true;
static bool require_stopped=false,empty_answer=false;
static bool example_unavailable=false;
static bool registration_only=false;
static unsigned transports=2,queries=0,starts=0,stops=0;
int fake_getifaddrs(struct ifaddrs **out) { *out=NULL;return 0; }
void fake_freeifaddrs(struct ifaddrs *out) { (void)out; }
int fake_access(const char *path,int mode) { (void)path;(void)mode;return 0; }
int fake_exec(const char *path,char *const args[],struct buffer *out,unsigned seconds) {
  (void)seconds;
  if(!strcmp(path,"test-dns")) {
    if(!strcmp(args[1],"stop")){alive=false;stops++;}
    if(!strcmp(args[1],"start")){alive=true;starts++;}
    return 0;
  }
  const char *cmd=args[2];assert(cmd);
  if(registration_only)
    assert(!strcmp(cmd,"show ip name-server") ||
           !strcmp(cmd,"system configuration save") ||
           !strcmp(cmd,"ip name-server 192.0.2.1:5354") ||
           !strcmp(cmd,"no ip name-server 192.0.2.1:5354"));
  if(!strcmp(cmd,"show running-config")) {
    const char *config="dns-proxy\n    https upstream https://1.1.1.1/dns-query dnsm\n    tls upstream 8.8.8.8 853 sni dns.google spki ABC\n";
    return m_buffer(out,config,strlen(config));
  }
  if(!strcmp(cmd,"show ip name-server")) {
    const char *config=registered?"server:\n address: 192.0.2.1\n port: 5354\n service: Dns::Manager\n":"server:\n address: 8.8.8.8\n global: 0\n service: Dns::Manager\n";
    return m_buffer(out,config,strlen(config));
  }
  if(!strcmp(cmd,"no dns-proxy https upstream"))https_on=false;
  if(!strcmp(cmd,"no dns-proxy tls upstream"))tls_on=false;
  if(!strcmp(cmd,"dns-proxy https upstream https://1.1.1.1/dns-query dnsm"))https_on=true;
  if(!strcmp(cmd,"dns-proxy tls upstream 8.8.8.8 853 sni dns.google spki ABC"))tls_on=true;
  if(!strcmp(cmd,"no ip name-server 192.0.2.1:5354"))registered=false;
  if(!strcmp(cmd,"ip name-server 192.0.2.1:5354"))registered=true;
  return 0;
}
static bool isolated_ndm;
int fake_exec_env(const char *path, char *const args[], char *const env[], struct buffer *out, unsigned seconds) {
  assert(!strcmp(path,"/bin/ndmc") && env);
  for (size_t i = 0; env[i]; i++) {
    assert(strncmp(env[i], "LD_LIBRARY_PATH=", 16) && strncmp(env[i], "LD_PRELOAD=", 11));
    if (!strcmp(env[i], "SDM_TEST_NDM=keep")) isolated_ndm = true;
  }
  return fake_exec(path,args,out,seconds);
}
int fake_dns(const char *address,const char *domain,uint16_t type,bool tcp,uint8_t *answer,size_t *size) {
  (void)address;(void)type;queries++;
  if(require_stopped)assert(!alive && !registered && https_on && tls_on);
  if(example_unavailable && !strcmp(domain,"example.com"))return -1;
  if(!(transports&(tcp?2U:1U)))return -1;
  *size=dns_make_question(answer,domain,1,123);dns_put16(answer+2,0x8180);
  /* This resolver answers real public domains, but omits SOA on NXDOMAIN. */
  if(strcmp(domain,"example.com") && strcmp(domain,"github.com")) {
    dns_put16(answer+2,0x8183);
    return 0;
  }
  if(!empty_answer) {
    uint8_t rr[]={0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,1,1,1,1};
    dns_put16(answer+6,1);memcpy(answer+*size,rr,sizeof(rr));*size+=sizeof(rr);
  }
  return 0;
}
int main(void) {
  const char *files[] = {"/opt/sbin/smartdns-manager", "/opt/etc/init.d/smartdns-dns"};
  const char *package_files[] = {"bin/smartdns-manager", "services/smartdns-dns"};
  J *installed = json_object_new_object(), *manifest = json_object_new_object();
  for (size_t n = 0; n < 2; ++n) {
    m_text(installed, files[n], "original");
    m_text(manifest, package_files[n], "original");
  }
  assert(upgrade_files_match(installed, manifest, files, package_files, 2));
  m_text(manifest, package_files[0], "rebuilt");
  assert(!upgrade_files_match(installed, manifest, files, package_files, 2));
  json_object_put(installed);
  json_object_put(manifest);

  assert(recovery_probe("8.8.8.8:53")==2);assert(queries==2);
  transports=1;assert(recovery_probe("8.8.8.8:53")==1);
  empty_answer=true;assert(!recovery_probe("8.8.8.8:53"));empty_answer=false;
  struct installation i={0};i.keenetic=true;i.owner=json_object_new_object();
  J *checks=json_object_new_object(),*entry=json_object_new_object();m_flag(entry,"tcp",true);
  m_add(checks,"8.8.8.8:53",entry);m_add(i.owner,"recovery_transports",checks);
  struct buffer bootstrap={0};bootstrap_config(&i,&bootstrap);
  assert(!strncmp(bootstrap.data,"bootstrap 8.8.8.8:53\n",21));free(bootstrap.data);
  snprintf(i.m.init,sizeof(i.m.init),"test-dns");m_text(i.owner,"target","192.0.2.1:5354");
  assert(!setenv("LD_LIBRARY_PATH","/opt/lib",1) && !setenv("LD_PRELOAD","/opt/lib/fixture.so",1));
  assert(!setenv("SDM_TEST_NDM","keep",1));
  assert(!capture_dns(&i) && isolated_ndm);
  assert(!strcmp(getenv("LD_LIBRARY_PATH"),"/opt/lib") && !strcmp(getenv("LD_PRELOAD"),"/opt/lib/fixture.so"));
  unsetenv("LD_LIBRARY_PATH");
  unsetenv("LD_PRELOAD");
  assert(json_object_array_length(m_get(i.owner,"manuals"))==0);
  transports=2;example_unavailable=true;assert(!verify_original_dns(&i));example_unavailable=false;
  assert(!verify_original_dns(&i));
  assert(!route_dns(&i,true));assert(registered && !https_on && !tls_on);
  require_stopped=true;assert(!restore_original_dns(&i,true));
  assert(!alive && !registered && https_on && tls_on && stops==1 && starts==0);
  require_stopped=false;alive=true;assert(!route_dns(&i,true));
  transports=0;require_stopped=true;assert(restore_original_dns(&i,true));
  assert(alive && registered && !https_on && !tls_on && starts==1);
  assert(m_get(i.owner,"original_dns"));
  assert(!route_dns(&i,false));
  assert(!registered && https_on && tls_on);
  registration_only=true;
  m_flag(i.owner,"registration_only",true);
  assert(!route_dns(&i,true));
  assert(registered && https_on && tls_on);
  unsigned before_removal=queries;
  assert(!restore_original_dns(&i,false));
  assert(!registered && !alive && https_on && tls_on && queries==before_removal);
  json_object_put(i.owner);
  puts("Installer recovery preserves DNS settings, verifies failed-install recovery and skips probes on uninstall.");
  return 0;
}
