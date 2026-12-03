/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
struct installation {
  struct manager m;
  bool keenetic;
  char bin[4096], panel[4096], owner_path[4096], package[4096];
  J *owner;
  int lockfd;
  bool lock_held;
};
static int run_command(struct installation *i, const char *path, const char *a,
                       const char *b, const char *c, struct buffer *out) {
  char *args[] = {(char *)path, (char *)a, (char *)b, (char *)c, NULL};
  return m_exec(path, args, out, 45)
             ? m_error(&i->m, "Команда %s не выполнена: %.250s", path,
                       out && out->data ? out->data : "")
             : 0;
}
/* The firmware CLI must load KeeneticOS libraries even when the installer
   was started by an Entware shell. Leave Entware tools' environment intact. */
static int run_ndm(const char *path, const char *command, struct buffer *out) {
  char *args[] = {(char *)path, strstr(path, "ndmq") ? "-p" : "-c", (char *)command, NULL};
  if (!strncmp(path, "/opt/", 5) || (!getenv("LD_LIBRARY_PATH") && !getenv("LD_PRELOAD")))
    return m_exec(path, args, out, 45);
  extern char **environ;
  size_t count = 0;
  while (environ[count]) count++;
  char **env = calloc(count + 1, sizeof(*env));
  if (!env) return -1;
  size_t used = 0;
  for (size_t i = 0; i < count; i++)
    if (strncmp(environ[i], "LD_LIBRARY_PATH=", 16) && strncmp(environ[i], "LD_PRELOAD=", 11))
      env[used++] = environ[i];
  int result = m_exec_env(path, args, env, out, 45);
  free(env);
  return result;
}
static int ndm(struct installation *i, const char *command,
               struct buffer *out) {
  const char *paths[] = {"/bin/ndmc",      "/usr/sbin/ndmc", "/usr/bin/ndmc",
                         "/opt/sbin/ndmc", "/opt/bin/ndmc",  "/bin/ndmq",
                         "/usr/sbin/ndmq", "/usr/bin/ndmq",  "/opt/bin/ndmq"};
  for (size_t n = 0; n < sizeof(paths) / sizeof(*paths); n++)
    if (!access(paths[n], X_OK)) {
      struct buffer own = {0};
      struct buffer *result = out ? out : &own;
      int r = run_ndm(paths[n], command, result);
      if (r) m_error(&i->m, "Команда %s не выполнена: %.250s", paths[n],
                     result->data ? result->data : "");
      if (!r && result->data &&
          (strstr(result->data, "error[") ||
           strstr(result->data, "command failed") ||
           strstr(result->data, "Core::Configurator: not found")))
        r = m_error(&i->m, "Keenetic отклонил настройку DNS");
      if (r && !strcmp(command, "show running-config"))
        m_error(&i->m, "Не удалось прочитать исходные настройки DNS Keenetic");
      free(own.data);
      return r;
    }
  return m_error(&i->m, "Не найдены ndmc/ndmq");
}
static bool safe_interface(const char *s) {
  return *s && strlen(s) <= 80 &&
         strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
                   "789_.:/-") == strlen(s);
}
static void capture_server(J *fields, J *providers, J *manuals) {
  const char *service = m_str(fields, "service"), *iface = NULL;
  bool ipv6 = false;
  if (!strncmp(service, "Dhcp::Client-", 13))
    iface = service + 13;
  else if (!strncmp(service, "Ip6::Dhcp::Client-", 18)) {
    iface = service + 18;
    ipv6 = true;
  }
  if (iface && safe_interface(iface)) {
    bool found = false;
    for (size_t n = 0; n < json_object_array_length(providers); n++) {
      J *v = json_object_array_get_idx(providers, n);
      if (!strcmp(m_str(v, "interface"), iface) && m_bool(v, "ipv6") == ipv6)
        found = true;
    }
    if (!found) {
      J *v = json_object_new_object();
      m_text(v, "interface", iface);
      m_flag(v, "ipv6", ipv6);
      json_object_array_add(providers, v);
    }
  }
  uint8_t ip[4];
  const char *address = m_str(fields, "address"), *port = m_str(fields, "port"),
             *global = m_str(fields, "global");
  if (inet_pton(AF_INET, address, ip) == 1 && ip[0] && ip[0] < 224 &&
      !strcmp(service, "Dns::Manager") && !*m_str(fields, "interface") &&
      !*m_str(fields, "domain") && (!*port || !strcmp(port, "53")) &&
      (!*global || !strcmp(global, "0")) && !m_contains(manuals, address))
    json_object_array_add(manuals, json_object_new_string(address));
}
static int capture_dns(struct installation *i) {
  if (i->keenetic) {
    struct buffer output = {0};
    if (ndm(i, "show ip name-server", &output)) {
      free(output.data);
      return -1;
    }
    J *providers = json_object_new_array(), *manuals = json_object_new_array(),
      *fields = json_object_new_object();
    char *save, *line = strtok_r(output.data ? output.data : "", "\n", &save);
    for (; line; line = strtok_r(NULL, "\n", &save)) {
      while (isspace((unsigned char)*line))
        line++;
      char *colon = strchr(line, ':');
      if (!colon)
        continue;
      *colon++ = 0;
      while (isspace((unsigned char)*colon))
        colon++;
      size_t n = strlen(colon);
      while (n && isspace((unsigned char)colon[n - 1]))
        colon[--n] = 0;
      if (!strcmp(line, "server")) {
        capture_server(fields, providers, manuals);
        json_object_put(fields);
        fields = json_object_new_object();
      } else
        m_text(fields, line, colon);
    }
    capture_server(fields, providers, manuals);
    json_object_put(fields);
    free(output.data);
    m_add(i->owner, "providers", providers);
    m_add(i->owner, "manuals", manuals);
    output = (struct buffer){0};
    if (ndm(i, "show running-config", &output)) {
      free(output.data);
      return -1;
    }
    J *snapshot = m_keenetic_dns_snapshot(output.data);
    free(output.data);
    if (!snapshot)
      return m_error(&i->m, "Не удалось сохранить настройки DNS");
    m_add(i->owner, "original_dns", snapshot);
    /* show ip name-server can label an encrypted upstream as Dns::Manager.
       Restore only actual plain DNS directives, never invent an extra UDP DNS.
     */
    J *plain = json_object_new_array(),
      *directives = m_get(snapshot, "ip_name_servers");
    for (size_t n = 0; n < json_object_array_length(directives); n++) {
      const char *command =
          json_object_get_string(json_object_array_get_idx(directives, n));
      char address[128], extra[32];
      uint8_t numeric[4];
      if (sscanf(command, "ip name-server %127s %31s", address, extra) != 1)
        continue;
      char *port = strchr(address, ':');
      if (port) {
        if (strcmp(port, ":53"))
          continue;
        *port = 0;
      }
      if (inet_pton(AF_INET, address, numeric) == 1 &&
          !m_contains(plain, address))
        json_object_array_add(plain, json_object_new_string(address));
    }
    m_add(i->owner, "manuals", plain);
    return 0;
  }
  struct buffer value = {0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].noresolv", &value);
  if (value.data)
    value.data[strcspn(value.data, "\r\n")] = 0;
  m_text(i->owner, "noresolv", value.data ? value.data : "");
  free(value.data);
  value = (struct buffer){0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].server", &value);
  J *servers = json_object_new_array();
  if (value.data) {
    char *save, *s = strtok_r(value.data, " \t\r\n", &save);
    for (; s; s = strtok_r(NULL, " \t\r\n", &save))
      if (*s != '/')
        json_object_array_add(servers, json_object_new_string(s));
  }
  free(value.data);
  m_add(i->owner, "servers", servers);
  i->m.error[0] = 0;
  return 0;
}
static int providers(struct installation *i, bool enable) {
  J *rows = m_get(i->owner, "providers");
  if (!rows)
    return 0;
  for (size_t n = 0; n < json_object_array_length(rows); n++) {
    J *row = json_object_array_get_idx(rows, n);
    const char *iface = m_str(row, "interface");
    if (!safe_interface(iface))
      return m_error(&i->m, "Неверный интерфейс DNS в журнале");
    char command[256];
    snprintf(command, sizeof(command), "%sinterface %s %s", enable ? "" : "no ",
             iface,
             m_bool(row, "ipv6") ? "ipv6 name-servers auto"
                                 : "ip dhcp client name-servers");
    if (ndm(i, command, NULL))
      return -1;
  }
  if (enable)
    for (size_t n = 0; n < json_object_array_length(rows); n++) {
      J *row = json_object_array_get_idx(rows, n);
      if (m_bool(row, "ipv6"))
        continue;
      char command[256];
      snprintf(command, sizeof(command), "interface %s ip dhcp client renew",
               m_str(row, "interface"));
      if (ndm(i, command, NULL))
        return -1;
    }
  return 0;
}
static int registration_present(struct installation *i) {
  struct buffer output = {0};
  if (ndm(i, "show ip name-server", &output)) {
    free(output.data);
    return -1;
  }
  char expected[64];
  snprintf(expected, sizeof(expected), "%.63s", m_str(i->owner, "target"));
  char *colon = strrchr(expected, ':');
  if (!colon) {
    free(output.data);
    return -1;
  }
  *colon = 0;
  char address[128] = "", port[32] = "", *save,
       *line = strtok_r(output.data ? output.data : "", "\n", &save);
  bool found = false;
  for (; line; line = strtok_r(NULL, "\n", &save)) {
    while (isspace((unsigned char)*line))
      line++;
    if (!strncmp(line, "server:", 7) || !strncmp(line, "address:", 8)) {
      if (!strcmp(address, expected) && !strcmp(port, "5354"))
        found = true;
      address[0] = port[0] = 0;
    }
    if (!strncmp(line, "address:", 8))
      sscanf(line + 8, "%127s", address);
    else if (!strncmp(line, "port:", 5))
      sscanf(line + 5, "%31s", port);
  }
  if (!strcmp(address, expected) && !strcmp(port, "5354"))
    found = true;
  free(output.data);
  return found ? 1 : 0;
}
static int uci_value(struct installation *i, const char *action,
                     const char *key, const char *value) {
  char argument[1024];
  if (value)
    snprintf(argument, sizeof(argument), "%s=%s", key, value);
  else
    snprintf(argument, sizeof(argument), "%s", key);
  return run_command(i, "/sbin/uci", action, argument, NULL, NULL);
}
static int encrypted_dns(struct installation *i, bool restore) {
  J *snapshot = m_get(i->owner, "original_dns");
  if (!snapshot)
    return 0; /* Older owned installations never changed DoH/DoT. */
  const char *names[] = {"https", "tls"};
  for (unsigned k = 0; k < 2; k++) {
    J *commands = m_get(snapshot, names[k]);
    if (restore) {
      for (size_t n = 0; n < json_object_array_length(commands); n++) {
        const char *command =
            json_object_get_string(json_object_array_get_idx(commands, n));
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "dns-proxy %s upstream ", names[k]);
        if (strncmp(command, prefix, strlen(prefix)) ||
            strpbrk(command, "\r\n") || ndm(i, command, NULL))
          return -1;
      }
    } else if (json_object_array_length(commands)) {
      char command[64];
      snprintf(command, sizeof(command), "no dns-proxy %s upstream", names[k]);
      if (ndm(i, command, NULL))
        return -1;
    }
  }
  return 0;
}
static int route_dns(struct installation *i, bool install) {
  if (i->keenetic) {
    char command[512];
    if (m_bool(i->owner, "registration_only")) {
      snprintf(command, sizeof(command), "%sip name-server %s",
               install ? "" : "no ", m_str(i->owner, "target"));
      int command_result = ndm(i, command, NULL);
      if (install && command_result)
        return -1;
      if (registration_present(i) != (install ? 1 : 0))
        return m_error(&i->m, "Не подтверждена регистрация DNS в KeeneticOS");
      return ndm(i, "system configuration save", NULL);
    }
    if (install) {
      snprintf(command, sizeof(command), "ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) || providers(i, false) ||
          encrypted_dns(i, false))
        return -1;
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "no ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
    } else {
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
      if (providers(i, true) || encrypted_dns(i, true))
        return -1;
      snprintf(command, sizeof(command), "no ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) && registration_present(i) != 0)
        return -1;
    }
    return ndm(i, "system configuration save", NULL);
  }
  if (install) {
    J *servers = m_get(i->owner, "servers");
    for (size_t n = 0; n < json_object_array_length(servers); n++)
      if (uci_value(
              i, "del_list", "dhcp.@dnsmasq[0].server",
              json_object_get_string(json_object_array_get_idx(servers, n))))
        return -1;
    if (uci_value(i, "add_list", "dhcp.@dnsmasq[0].server", "127.0.0.1#5354") ||
        uci_value(i, "set", "dhcp.@dnsmasq[0].noresolv", "1"))
      return -1;
  } else {
    uci_value(i, "del_list", "dhcp.@dnsmasq[0].server", "127.0.0.1#5354");
    const char *was = m_str(i->owner, "noresolv");
    if (*was) {
      if (uci_value(i, "set", "dhcp.@dnsmasq[0].noresolv", was))
        return -1;
    } else
      uci_value(i, "delete", "dhcp.@dnsmasq[0].noresolv", NULL);
    J *servers = m_get(i->owner, "servers");
    for (size_t n = 0; n < json_object_array_length(servers); n++)
      if (uci_value(
              i, "add_list", "dhcp.@dnsmasq[0].server",
              json_object_get_string(json_object_array_get_idx(servers, n))))
        return -1;
  }
  if (run_command(i, "/sbin/uci", "commit", "dhcp", NULL, NULL))
    return -1;
  return run_command(i, "/etc/init.d/dnsmasq", "restart", NULL, NULL, NULL);
}
static int remove_tree(const char *path) {
  struct stat st;
  if (lstat(path, &st))
    return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(st.st_mode))
    return unlink(path);
  DIR *d = opendir(path);
  if (!d)
    return -1;
  struct dirent *entry;
  int result = 0;

  while ((entry = readdir(d))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
      continue;
    char sub[4352];
    if (snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name) >=
            (int)sizeof(sub) ||
        remove_tree(sub))
      result = -1;
  }
  closedir(d);
  return result ? -1 : rmdir(path);
}
static int copy_file(struct installation *i, const char *rel,
                     const char *destination) {
  char source[4352];
  snprintf(source, sizeof(source), "%s/%s", i->package, rel);
  size_t n;
  char *data = m_read(source, 24 << 20, &n);
  if (!data)
    return m_error(&i->m, "Нет файла пакета: %s", rel);
  int r = m_write(destination, data, n);
  free(data);
  if (!r)
    r = chmod(destination, 0755);
  return r ? m_error(&i->m, "Не удалось установить %s", destination) : 0;
}
static unsigned probe_domain(const char *address, const char *domain) {
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!wire)
    return 0;
  unsigned result = 0;
  for (unsigned tcp = 0; tcp < 2; tcp++) {
    size_t n = 0;
    if (!m_dns(address, domain, 1, tcp != 0, wire, &n) &&
        m_recovery_answer(wire, n))
      result |= 1U << tcp;
  }
  free(wire);
  return result;
}
static unsigned recovery_probe(const char *address) {
  return probe_domain(address, "example.com");
}
static int plain_probe(const char *address) {
  return recovery_probe(address) ? 0 : -1;
}
static bool resolver_answers(const char *endpoint) {
  /* A valid positive answer proves the resolver can serve an ordinary query.
     Try other real domains if the first is filtered or unavailable. */
  const char *const domains[] = {"example.com", "www.iana.org", "github.com"};
  for (size_t n = 0; n < sizeof(domains) / sizeof(domains[0]); n++) {
    unsigned transports = probe_domain(endpoint, domains[n]);
    fprintf(stderr, "DNS recovery %s %s: UDP=%s TCP=%s\n", endpoint, domains[n],
            transports & 1 ? "OK" : "FAIL", transports & 2 ? "OK" : "FAIL");
    if (transports)
      return true;
  }
  return false;
}
static void bootstrap_config(struct installation *i, struct buffer *conf) {
  const char *tested[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
  const char *defaults[] = {"77.88.8.8:53",
                            "77.88.8.8:1253",
                            "8.8.8.8:53",
                            "1.1.1.1:53",
                            "[2606:4700:4700::1111]:53",
                            "[2001:4860:4860::8888]:53"};
  J *seen = json_object_new_array(),
    *checks = m_get(i->owner, "recovery_transports");
  for (unsigned phase = 0; phase < 2; phase++) {
    size_t count = phase ? 6 : 3;
    for (size_t n = 0; n < count; n++) {
      const char *address = phase ? defaults[n] : tested[n];
      if ((!phase && !m_bool(m_get(checks, address), "tcp")) ||
          m_contains(seen, address))
        continue;
      m_printf(conf, "bootstrap %s\n", address);
      json_object_array_add(seen, json_object_new_string(address));
    }
  }
  json_object_put(seen);
}
static int verify_original_dns(struct installation *i) {
  struct ifaddrs *addresses = NULL;
  getifaddrs(&addresses);
  J *endpoints = m_recovery_endpoints(m_str(i->owner, "target"), addresses);
  if (addresses)
    freeifaddrs(addresses);
  const char *saved = m_str(i->owner, "recovery_endpoint");
  if (*saved) {
    json_object_put(endpoints);
    endpoints = json_object_new_array();
    json_object_array_add(endpoints, json_object_new_string(saved));
  }
  for (size_t n = 0; n < json_object_array_length(endpoints); n++) {
    const char *endpoint =
        json_object_get_string(json_object_array_get_idx(endpoints, n));
    if (resolver_answers(endpoint)) {
      m_text(i->owner, "recovery_endpoint", endpoint);
      json_object_put(endpoints);
      return 0;
    }
  }
  json_object_put(endpoints);
  return m_error(&i->m, "Не подтверждена работа исходного системного DNS");
}
static int restore_original_dns(struct installation *i, bool verify) {
  if (route_dns(i, false) || (i->keenetic && registration_present(i) != 0) ||
      run_command(i, i->m.init, "stop", NULL, NULL, NULL))
    goto protect;
  if (!verify)
    return 0;
  for (unsigned n = 0; n < 4; n++) {
    if (!verify_original_dns(i))
      return 0;
    struct timespec pause = {0, 250000000};
    nanosleep(&pause, NULL);
  }
protect:
  run_command(i, i->m.init, "start", NULL, NULL, NULL);
  route_dns(i, true);
  return m_error(&i->m, verify ?
      "Восстановление исходного DNS не подтверждено; SmartDNS и файлы сохранены" :
      "Не удалось восстановить настройки штатного DNS; SmartDNS и файлы сохранены");
}
static int free_port(unsigned port) {
  for (unsigned type = 0; type < 2; type++) {
    int fd = socket(AF_INET, type ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0)
      return -1;
    if (type) {
      int yes = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    int r = bind(fd, (struct sockaddr *)&a, sizeof(a));
    if (!r && type)
      r = listen(fd, 1);
    close(fd);
    if (r)
      return -1;
  }
  return 0;
}
static int validate_files(struct installation *i, bool installed) {
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *files = installed ? m_copy(m_get(i->owner, "files")) : m_json_file(path);
  if (!files || !json_object_is_type(files, json_type_object)) {
    if (files)
      json_object_put(files);
    return m_error(&i->m, "Нет списка контрольных сумм");
  }
  int result = 0;
  if (!installed && (!m_get(files, "bin/smartdns-manager") ||
                     !m_get(files, "services/smartdns-dns") ||
                     !m_get(files, "services/smartdns-manager") ||
                     !m_get(files, "seed/russiafancy.hosts") ||
                     !m_get(files, "platform.txt"))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный установочный пакет");
  }
  if (installed && (!m_get(files, i->bin) || !m_get(files, i->m.init) ||
                    !m_get(files, i->panel))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный журнал владения файлами");
  }
  json_object_object_foreach(files, key, value) {
    if (*key == '/' && !installed) {
      result = -1;
      break;
    }
    if (strstr(key, "..")) {
      result = -1;
      break;
    }
    if (installed)
      snprintf(path, sizeof(path), "%s", key);
    else
      snprintf(path, sizeof(path), "%s/%s", i->package, key);
    struct stat st;
    if (lstat(path, &st) || !S_ISREG(st.st_mode)) {
      result = -1;
      break;
    }
    size_t n;
    char *data = m_read(path, 32 << 20, &n);
    char hash[65];
    if (data)
      m_hash(data, n, hash);
    free(data);
    if (!data || strcmp(hash, json_object_get_string(value))) {
      result = -1;
      break;
    }
  }
  json_object_put(files);
  return result ? m_error(&i->m,
                          "Файлы изменены или контрольные суммы не совпадают")
                : 0;
}
static int cleanup(struct installation *i) {
  const char *files[] = {i->m.init, i->panel, i->bin, i->m.conf};
  for (size_t n = 0; n < 4; n++)
    if (unlink(files[n]) && errno != ENOENT)
      return -1;
  if (remove_tree(i->m.dir))
    return -1;
  if (i->keenetic) {
    unlink("/opt/var/log/smartdns-dns.log");
    unlink("/opt/var/log/smartdns-dns.log.previous");
    unlink("/opt/var/log/smartdns-manager.log");
    unlink("/opt/var/run/smartdns-dns.pid");
    unlink("/opt/var/run/smartdns-manager.pid");
  }
  char state[4096];
  snprintf(state, sizeof(state), "%s", i->owner_path);
  char *slash = strrchr(state, '/');
  if (slash)
    *slash = 0;
  return remove_tree(state);
}
static int stop_services(struct installation *i) {
  int r = run_command(i, i->panel, "stop", NULL, NULL, NULL);
  int s = run_command(i, i->m.init, "stop", NULL, NULL, NULL);
  if (!i->keenetic) {
    run_command(i, i->panel, "disable", NULL, NULL, NULL);
    run_command(i, i->m.init, "disable", NULL, NULL, NULL);
  }
  return r || s ? -1 : 0;
}
static bool owner_valid(struct installation *i) {
  if (!i->owner || strcmp(m_str(i->owner, "product"), "SmartDNS Manager") ||
      strcmp(m_str(i->owner, "layout"), "c11-clean-v1") ||
      strcmp(m_str(i->owner, "platform"), i->keenetic ? "keenetic" : "openwrt"))
    return false;
  char target[128];
  snprintf(target, sizeof(target), "%s", m_str(i->owner, "target"));
  char *port = strrchr(target, ':');
  if (!port || strcmp(port, ":5354"))
    return false;
  *port = 0;
  uint8_t ip[4];
  return inet_pton(AF_INET, target, ip) == 1 &&
         (i->keenetic ? (ip[0] && ip[0] != 127 && ip[0] < 224)
                      : !strcmp(target, "127.0.0.1"));
}
/* Keep the original owner record and executables until the new services pass verification. */
static void upgrade_path(const struct installation *i, const char *name,
                         char path[4352]) {
  size_t dir = (size_t)(strrchr(i->owner_path, '/') - i->owner_path);
  snprintf(path, 4352, "%.*s/upgrade/%s", (int)dir, i->owner_path, name);
}
static int upgrade_copy(const char *from, const char *to, bool executable) {
  size_t size;
  char *data = m_read(from, 24 << 20, &size);
  if (!data)
    return -1;
  int r = m_write(to, data, size);
  free(data);
  return r || (executable && chmod(to, 0755)) ? -1 : 0;
}
static int upgrade_finish(struct installation *i, const char *journal) {
  /* Removing the journal marks commit, or completion of rollback. */
  if (unlink(journal))
    return -1;
  char path[4352];
  upgrade_path(i, "", path);
  if (remove_tree(path))
    fprintf(stderr, "SmartDNS Manager: резервные файлы обновления остались в %s\n", path);
  return 0;
}
static int upgrade_stop(struct installation *i) {
  if (run_command(i, i->panel, "stop", NULL, NULL, NULL))
    return -1;
  return run_command(i, i->m.init, "stop", NULL, NULL, NULL);
}
static int upgrade_start(struct installation *i) {
  return run_command(i, i->m.init, "start", NULL, NULL, NULL) ||
         run_command(i, i->panel, "start", NULL, NULL, NULL);
}
static int upgrade_rollback(struct installation *i, const char *journal) {
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  if (upgrade_stop(i))
    return -1;
  for (size_t n = 0; n < 3; ++n) {
    char path[4352];
    upgrade_path(i, names[n], path);
    if (upgrade_copy(path, files[n], true))
      return -1;
  }
  if (upgrade_copy(journal, i->owner_path, false) || upgrade_start(i))
    return -1;
  return upgrade_finish(i, journal);
}
static bool upgrade_files_match(J *installed, J *manifest, const char *const *files,
                                const char *const *package_files, size_t count) {
  for (size_t n = 0; n < count; ++n)
    if (strcmp(m_str(installed, files[n]), m_str(manifest, package_files[n])))
      return false;
  return true;
}
static int upgrade_installation(struct installation *i, const char *journal) {
  if (!owner_valid(i) || !m_bool(i->owner, "committed"))
    return m_error(&i->m, "Не найдена завершённая установка SmartDNS 0.6.x");
  if (validate_files(i, true) || validate_files(i, false))
    return -1;
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  const char *package_files[] = {"bin/smartdns-manager", "services/smartdns-dns",
                                 "services/smartdns-manager"};
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *manifest = m_json_file(path);
  if (!manifest)
    return m_error(&i->m, "Нет списка контрольных сумм пакета");
  if (!strcmp(m_str(i->owner, "version"), SMARTDNS_VERSION) &&
      upgrade_files_match(m_get(i->owner, "files"), manifest, files, package_files, 3)) {
    json_object_put(manifest);
    puts("SmartDNS Manager " SMARTDNS_VERSION " уже установлен.");
    return 0;
  }
  snprintf(i->m.address, sizeof(i->m.address), "%s", m_str(i->owner, "target"));
  char system[320];
  snprintf(system, sizeof(system), "%.*s:53",
           (int)(strrchr(i->m.address, ':') - i->m.address), i->m.address);
  /* Require the same working system DNS path after the update, if present before it. */
  const bool verify_system = !m_verify(&i->m, system);
  *i->m.error = 0;
  J *hashes = json_object_new_object();
  for (size_t n = 0; n < 3; ++n) {
    upgrade_path(i, names[n], path);
    if (upgrade_copy(files[n], path, false)) {
      json_object_put(hashes);
      json_object_put(manifest);
      return m_error(&i->m, "Не удалось создать резервную копию программы");
    }
    m_text(hashes, files[n], m_str(manifest, package_files[n]));
  }
  json_object_put(manifest);
  if (upgrade_copy(i->owner_path, journal, false)) {
    json_object_put(hashes);
    return m_error(&i->m, "Не удалось сохранить журнал обновления");
  }
  int failed = upgrade_stop(i);
  for (size_t n = 0; n < 3 && !failed; ++n)
    failed = copy_file(i, package_files[n], files[n]);
  m_add(i->owner, "files", hashes);
  m_text(i->owner, "version", SMARTDNS_VERSION);
  if (!failed && !upgrade_start(i) && !m_verify(&i->m, NULL) &&
      (!verify_system || !m_verify(&i->m, system)) &&
      !m_json_save(i->owner_path, i->owner) && !upgrade_finish(i, journal)) {
    puts("SmartDNS Manager обновлён до " SMARTDNS_VERSION ". Настройки и правила сохранены.");
    return 0;
  }
  char error[512];
  snprintf(error, sizeof(error), "%s", *i->m.error ? i->m.error : "ошибка замены или запуска служб");
  return m_error(&i->m, "Обновление отменено: %s. %s", error,
                 upgrade_rollback(i, journal) ?
                     "Повторите команду обновления для восстановления предыдущей версии" :
                     "Предыдущая версия восстановлена");
}
static int recover_install(struct installation *i) {
  if (!owner_valid(i))
    return m_error(&i->m, "Неверный журнал прерванной установки");
  const char *paths[] = {i->bin, i->m.init, i->panel};
  J *files = m_get(i->owner, "files");
  for (size_t n = 0; n < 3; n++) {
    struct stat st;
    if (lstat(paths[n], &st)) {
      if (errno == ENOENT)
        continue;
      return -1;
    }
    const char *wanted = m_str(files, paths[n]);
    size_t size;
    char *data = m_read(paths[n], 24 << 20, &size);
    char hash[65];
    if (data)
      m_hash(data, size, hash);
    bool valid = data && strlen(wanted) == 64 && !strcmp(wanted, hash);
    free(data);
    if (!valid)
      return m_error(&i->m, "Файл прерванной установки изменён: %s", paths[n]);
  }
  if (m_bool(i->owner, "dns_touched") && restore_original_dns(i, true))
    return -1;
  if (!access(i->panel, X_OK))
    run_command(i, i->panel, "stop", NULL, NULL, NULL);
  if (!access(i->m.init, X_OK))
    if (run_command(i, i->m.init, "stop", NULL, NULL, NULL))
      return -1;
  if (cleanup(i))
    return m_error(&i->m, "Не удалось убрать прерванную установку");
  return m_error(&i->m, "Прерванная установка отменена, исходный DNS "
                        "восстановлен. Повторите чистую установку.");
}
int m_install_main(int argc, char **argv) {
  struct installation *i = calloc(1, sizeof(*i));
  if (!i)
    return 1;
  i->lockfd = -1;
  bool removing = argc > 1 && !strcmp(argv[1], "uninstall"), yes = false;
  bool updating = argc > 1 && !strcmp(argv[1], "update");
  i->keenetic = access("/etc/openwrt_release", F_OK) != 0;
  const char *lan = "", *platform = "";
  snprintf(i->package, sizeof(i->package), ".");
  for (int n = 2; n < argc; n++) {
    if (!strcmp(argv[n], "--package") && n + 1 < argc)
      snprintf(i->package, sizeof(i->package), "%s", argv[++n]);
    else if (!strcmp(argv[n], "--lan-ip") && n + 1 < argc)
      lan = argv[++n];
    else if (!strcmp(argv[n], "--platform") && n + 1 < argc)
      platform = argv[++n];
    else if (!strcmp(argv[n], "--yes"))
      yes = true;
    else {
      fprintf(stderr, "Неизвестный параметр установщика: %s\n", argv[n]);
      free(i);
      return 2;
    }
  }
  if (*platform) {
    if (!strcmp(platform, "keenetic"))
      i->keenetic = true;
    else if (!strcmp(platform, "openwrt"))
      i->keenetic = false;
    else {
      free(i);
      return 2;
    }
  }
  snprintf(i->m.dir, sizeof(i->m.dir), "%s",
           i->keenetic ? "/opt/etc/smartdns-manager" : "/etc/smartdns-manager");
  snprintf(i->m.conf, sizeof(i->m.conf), "%s",
           i->keenetic ? "/opt/etc/smartdns.conf" : "/etc/smartdns.conf");
  snprintf(i->m.init, sizeof(i->m.init), "%s",
           i->keenetic ? "/opt/etc/init.d/S56smartdns-dns"
                       : "/etc/init.d/smartdns-dns");
  snprintf(i->panel, sizeof(i->panel), "%s",
           i->keenetic ? "/opt/etc/init.d/S57smartdns-manager"
                       : "/etc/init.d/smartdns-manager");
  snprintf(i->bin, sizeof(i->bin), "%s",
           i->keenetic ? "/opt/sbin/smartdns-manager"
                       : "/usr/sbin/smartdns-manager");
  snprintf(i->owner_path, sizeof(i->owner_path), "%s",
           i->keenetic ? "/opt/var/lib/smartdns-manager-install/owner.json"
                       : "/etc/smartdns-manager-install/owner.json");
  int result = -1;
  bool changed = false;
  if (geteuid() != 0) {
    m_error(&i->m, "Запустите установку от root");
    goto done;
  }
  mkdir(i->keenetic ? "/opt/var/lock" : "/var/lock", 0700);
  i->lockfd = open(i->keenetic ? "/opt/var/lock/smartdns-manager-install.lock"
                               : "/var/lock/smartdns-manager-install.lock",
                   O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (i->lockfd < 0 || flock(i->lockfd, LOCK_EX | LOCK_NB)) {
    m_error(&i->m, "Другая операция установки уже выполняется");
    goto done;
  }
  i->lock_held = true;
  if (i->keenetic && access("/opt/etc/init.d/rc.func", F_OK)) {
    m_error(&i->m, "Entware не установлен");
    goto done;
  }
  if (!i->keenetic && (access("/etc/openwrt_release", F_OK) ||
                       access("/etc/init.d/dnsmasq", X_OK))) {
    m_error(&i->m, "Нужен OpenWrt с dnsmasq");
    goto done;
  }
  char journal[4352];
  upgrade_path(i, "owner.json", journal);
  if (!access(journal, F_OK) && upgrade_rollback(i, journal)) {
    m_error(&i->m, "Не удалось восстановить предыдущую версию после прерванного обновления");
    goto done;
  }
  i->owner = m_json_file(i->owner_path);
  if (i->owner && owner_valid(i) && !m_bool(i->owner, "committed")) {
    recover_install(i);
    goto done;
  }
  if (updating) {
    result = upgrade_installation(i, journal);
    goto done;
  }
  if (removing) {
    if (!yes) {
      m_error(&i->m, "Для полного удаления укажите --yes");
      goto done;
    }
    if (!owner_valid(i)) {
      m_error(&i->m, "Собственная чистая установка не найдена");
      goto done;
    }
    snprintf(i->m.address, sizeof(i->m.address), "%s",
             m_str(i->owner, "target"));
    char *port = strrchr(i->m.address, ':');
    if (!port) {
      m_error(&i->m, "Повреждён журнал установки");
      goto done;
    }
    if (validate_files(i, true))
      goto done;
    if (restore_original_dns(i, false))
      goto done;
    if (stop_services(i) || cleanup(i))
      goto done;
    puts("SmartDNS Manager полностью удалён. Исходные настройки DNS "
         "восстановлены.");
    result = 0;
    goto done;
  }
  const char *occupied[] = {i->bin,   i->m.conf, i->m.init,
                            i->panel, i->m.dir,  i->owner_path};
  for (size_t n = 0; n < 6; n++) {
    struct stat occupied_stat;
    if (!lstat(occupied[n], &occupied_stat)) {
      m_error(&i->m,
              "Место занято: %s. Для установленной версии 0.6.x используйте --update.",
              occupied[n]);
      goto done;
    }
  }
  if (i->keenetic) {
    uint8_t ip[4];
    if (inet_pton(AF_INET, lan, ip) != 1 || !ip[0] || ip[0] == 127 ||
        ip[0] >= 224) {
      m_error(&i->m, "Нужен LAN IPv4 роутера");
      goto done;
    }
    snprintf(i->m.address, sizeof(i->m.address), "%s:5354", lan);
  } else
    snprintf(i->m.address, sizeof(i->m.address), "127.0.0.1:5354");
  if (free_port(5354) || free_port(8092)) {
    m_error(&i->m, "Порт 5354 или 8092 занят");
    goto done;
  }
  if (validate_files(i, false))
    goto done;
  char package_meta[4352];
  snprintf(package_meta, sizeof(package_meta), "%s/platform.txt", i->package);
  size_t pn;
  char *meta = m_read(package_meta, 128, &pn);
  if (!meta || strncmp(meta, i->keenetic ? "keenetic " : "openwrt ",
                       i->keenetic ? 9 : 8)) {
    free(meta);
    m_error(&i->m, "Пакет для другой платформы");
    goto done;
  }
  free(meta);
  /* The package launcher already exercises its ABI; retain an architecture
   * check for direct CLI use. */
  const char *architecture =
#if defined(__aarch64__)
      "arm64";
#elif defined(__arm__)
      "armv7";
#elif defined(__mips__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
      "mipsle";
#elif defined(__mips__)
      "mips";
#else
      "amd64";
#endif
  meta = m_read(package_meta, 128, &pn);
  char package_platform[32], package_arch[32];
  bool arch_ok =
      meta && sscanf(meta, "%31s %31s", package_platform, package_arch) == 2 &&
      !strcmp(package_arch, architecture);
  free(meta);
  if (!arch_ok) {
    m_error(&i->m, "Пакет для другого процессора");
    goto done;
  }
  struct statvfs fs;
  const char *fs_path = i->keenetic ? "/opt" : "/usr/sbin";
  if (statvfs(fs_path, &fs) ||
      (uint64_t)fs.f_bavail * fs.f_frsize < 6ULL << 20) {
    m_error(&i->m, "Нужно не менее 6 МиБ свободного места");
    goto done;
  }
  i->owner = json_object_new_object();
  m_text(i->owner, "product", "SmartDNS Manager");
  m_text(i->owner, "layout", "c11-clean-v1");
  m_text(i->owner, "version", SMARTDNS_VERSION);
  m_text(i->owner, "platform", i->keenetic ? "keenetic" : "openwrt");
  m_text(i->owner, "target", i->m.address);
  if (i->keenetic) {
    m_flag(i->owner, "registration_only", true);
    if (registration_present(i) != 0) {
      m_error(
          &i->m,
          "Не удалось подтвердить, что адрес SmartDNS свободен в KeeneticOS");
      goto done;
    }
  }
  char manifest_path[4352];
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  J *manifest = m_json_file(manifest_path),
    *expected_files = json_object_new_object();
  const char *from[] = {"bin/smartdns-manager", "services/smartdns-dns",
                        "services/smartdns-manager"};
  const char *to[] = {i->bin, i->m.init, i->panel};
  for (size_t n = 0; n < 3; n++)
    m_text(expected_files, to[n], m_str(manifest, from[n]));
  if (manifest)
    json_object_put(manifest);
  m_add(i->owner, "files", expected_files);
  if (!i->keenetic) {
    if (capture_dns(i) || verify_original_dns(i))
      goto done;
    const char *recovery[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
    J *checks = json_object_new_object();
    for (unsigned n = 0; n < 3; n++) {
      unsigned transports = recovery_probe(recovery[n]);
      J *entry = json_object_new_object();
      m_flag(entry, "udp", (transports & 1) != 0);
      m_flag(entry, "tcp", (transports & 2) != 0);
      m_add(checks, recovery[n], entry);
    }
    m_add(i->owner, "recovery_transports", checks);
  }
  if (m_json_save(i->owner_path, i->owner))
    goto done;
  changed = true;
  if (copy_file(i, "bin/smartdns-manager", i->bin) ||
      copy_file(i, "services/smartdns-dns", i->m.init) ||
      copy_file(i, "services/smartdns-manager", i->panel))
    goto rollback;
  char seed[4352];
  snprintf(seed, sizeof(seed), "%s/seed/russiafancy.hosts", i->package);
  char *init_args[] = {i->bin,   "init", "--data", i->m.dir,
                       "--seed", seed,   NULL};
  if (m_exec(i->bin, init_args, NULL, 30))
    goto rollback;
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  manifest = m_json_file(manifest_path);
  if (!manifest)
    goto rollback;
  {
    json_object_object_foreach(manifest, relative, checksum) {
      (void)checksum;
      if (strcmp(relative, "LICENSE") && strncmp(relative, "licenses/", 9) &&
          strncmp(relative, "certificates/", 13))
        continue;
      char source[4352], destination[4096];
      snprintf(source, sizeof(source), "%s/%s", i->package, relative);
      m_path(&i->m, destination, relative);
      size_t size;
      char *contents = m_read(source, 2 << 20, &size);
      int failed = contents ? m_write(destination, contents, size) : -1;
      free(contents);
      if (failed) {
        json_object_put(manifest);
        goto rollback;
      }
    }
  }
  json_object_put(manifest);
  struct buffer conf = {0};
  m_printf(&conf,
           "# SmartDNS Manager " SMARTDNS_VERSION
           "\nlisten %s\nhosts %s/active.hosts\ndns_profile "
           "normal\ngateway_local true\ngateway_fallback false\n",
           i->m.address, i->m.dir);
  const char *initial = getenv("SDM_INITIAL_UPSTREAM");
  if (initial && *initial) {
    struct upstream server;
    if (strpbrk(initial, "\r\n\t ") || upstream_init(&server, initial)) {
      free(conf.data);
      m_error(&i->m, "Неверный начальный DNS URL");
      goto rollback;
    }
    upstream_free(&server);
    m_printf(&conf, "upstream %s\n", initial);
  } else
    m_printf(&conf,
             "upstream quic://dns.quad9.net\nupstream "
             "quic://p0.freedns.controld.com\nupstream "
             "quic://dns.nextdns.io\nupstream quic://dns.comss.one\nupstream "
             "quic://dns.adguard-dns.com\nupstream "
             "quic://dns.alidns.com:853\nupstream quic://doq.ffmuc.net\n");
  bootstrap_config(i, &conf);
  m_printf(&conf, "cache_size 4096\nmin_ttl 60\nmax_ttl 86400\nlog info\n");
  int saved = m_write(i->m.conf, conf.data, conf.size);
  free(conf.data);
  if (saved)
    goto rollback;
  J *files = json_object_new_object();
  const char *installed[] = {i->bin, i->m.init, i->panel};
  for (unsigned n = 0; n < 3; n++) {
    size_t size;
    char *data = m_read(installed[n], 24 << 20, &size);
    if (!data) {
      json_object_put(files);
      goto rollback;
    }
    char hash[65];
    m_hash(data, size, hash);
    free(data);
    m_text(files, installed[n], hash);
  }
  m_add(i->owner, "files", files);
  if (m_json_save(i->owner_path, i->owner))
    goto rollback;
  if (!i->keenetic && (run_command(i, i->m.init, "enable", NULL, NULL, NULL) ||
                       run_command(i, i->panel, "enable", NULL, NULL, NULL)))
    goto rollback;
  if (m_service(&i->m, "start") || m_verify(&i->m, NULL))
    goto rollback;
  if (!i->keenetic) {
    bool dns_ok = false;
    for (unsigned n = 0; n < 3; n++) {
      if (!plain_probe(i->m.address)) {
        dns_ok = true;
        break;
      }
    }
    if (!dns_ok) {
      m_error(&i->m, "Внешние DNS-серверы не отвечают");
      goto rollback;
    }
  }
  m_flag(i->owner, "dns_touched", true);
  if (m_json_save(i->owner_path, i->owner) || route_dns(i, true))
    goto rollback;
  char system[320];
  snprintf(system, sizeof(system), "%s:53", i->keenetic ? lan : "127.0.0.1");
  if (m_verify(&i->m, system)) {
    if (!i->keenetic) {
      m_error(&i->m, "Системный DNS обходит SmartDNS; установка отменена");
      goto rollback;
    }
    fprintf(stderr, "SmartDNS зарегистрирован. Штатный DNS пока не подтвердил "
                    "передачу запросов в SmartDNS. Проверьте настройки DoH/DoT "
                    "и других DNS в KeeneticOS.\n");
  }
  if (run_command(i, i->panel, "start", NULL, NULL, NULL))
    goto rollback;
  m_flag(i->owner, "committed", true);
  if (m_json_save(i->owner_path, i->owner))
    goto rollback;
  printf("SmartDNS Manager " SMARTDNS_VERSION
         " установлен. Панель: http://%s:8092/\n",
         i->keenetic ? lan : "LAN_IP");
  result = 0;
  goto done;
rollback: {
  char failure[512];
  snprintf(failure, sizeof(failure), "%s",
           *i->m.error ? i->m.error : "ошибка запуска");
  bool restored = !m_bool(i->owner, "dns_touched") || !restore_original_dns(i, true);
  if (restored && !stop_services(i))
    cleanup(i);
  m_error(&i->m, "Установка отменена: %s%s", failure,
          restored ? "; исходный DNS восстановлен"
                   : "; восстановите DNS по журналу owner.json");
}
done:
  if (result)
    fprintf(stderr, "SmartDNS Manager: %s\n",
            *i->m.error ? i->m.error : "операция не выполнена");
  if (result && changed && !access(i->owner_path, F_OK))
    fprintf(stderr, "Журнал установки: %s\n", i->owner_path);
  if (i->owner)
    json_object_put(i->owner);
  if (i->lockfd >= 0) {
    close(i->lockfd);
  }
  free(i);
  return result ? 1 : 0;
}
