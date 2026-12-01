/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define AI_CATALOG_URL "https://raw.githubusercontent.com/shurshick/SmartDNS_Manager/main/manager/dns-ai-providers.json"
#define AI_STATE "active.hosts.dns-ai.json"
#define AI_CATALOG "dns-ai-catalog.json"
#define AI_MAX_PROVIDERS 8
#define AI_PROBE_MS 3500U
#define AI_CANDIDATE_MS 12000U
#define AI_SCAN_SECONDS 120U
extern const unsigned char smartdns_ai_catalog[];
extern const size_t smartdns_ai_catalog_size;

static unsigned domain_profile(const char *domain) {
  static const struct { const char *suffix; unsigned service; } domains[] = {
    {"chatgpt.com", 1}, {"openai.com", 1}, {"oaistatic.com", 1}, {"oaiusercontent.com", 1},
    {"oaistatsig.com", 1}, {"cdn.openaimerge.com", 1},
    {"claude.ai", 2}, {"claude.com", 2}, {"anthropic.com", 2}, {"claudeusercontent.com", 2},
    {"gemini.google.com", 4}, {"gemini.google", 4}, {"bard.google.com", 4},
    {"aistudio.google.com", 4}, {"generativelanguage.googleapis.com", 4},
    {"robinfrontend-pa.googleapis.com", 4}, {"proactivebackend-pa.googleapis.com", 4},
    {"alkalimakersuite-pa.clients6.google.com", 4}, {"gemini.gstatic.com", 4},
    {"cloudaicompanion.googleapis.com", 4}, {"cloudcode-pa.googleapis.com", 4},
  };
  size_t n = strlen(domain);
  for (size_t i = 0; i < sizeof(domains) / sizeof(*domains); i++) {
    size_t suffix = strlen(domains[i].suffix);
    if (n >= suffix && (n == suffix || domain[n - suffix - 1] == '.') &&
        !strcmp(domain + n - suffix, domains[i].suffix))
      return domains[i].service;
  }
  return 0;
}

J *m_ai_group_profiles(J *config) {
  J *result = NULL, *groups = m_get(config, "groups");
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns"))
      continue;
    if (!result)
      result = json_object_new_object();
    m_num(result, m_str(group, "id"), 0);
  }
  if (!result)
    return NULL;
  J *assignments = m_get(config, "rule_groups");
  json_object_object_foreach(assignments, domain, group) {
    J *profile = m_get(result, json_object_get_string(group));
    if (profile) {
      unsigned old = (unsigned)json_object_get_int(profile);
      if (old != DNS_AI_PROFILE_COUNT - 1)
        json_object_set_int(profile, (int)(old | domain_profile(domain)));
    }
  }
  return result;
}

bool m_ai_url(const char *url) {
  if (!*url || strlen(url) > 250)
    return false;
  struct upstream server;
  if (m_source_url(url, &server))
    return false;
  uint8_t address[16];
  bool valid = !strcmp(server.path, "/dns-query") && strchr(server.host, '.') &&
               strspn(server.host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") ==
                   strlen(server.host) &&
               inet_pton(AF_INET, server.host, address) != 1 && m_domain(server.host);
  upstream_free(&server);
  return valid;
}

static J *read_small(struct manager *m, const char *name) {
  char path[4096];
  m_path(m, path, name);
  size_t size;
  char *data = m_read(path, 16384, &size);
  J *result = data && !memchr(data, 0, size) ? m_json_parse(data) : NULL;
  free(data);
  return result;
}

static bool catalog_valid(J *catalog) {
  J *providers = m_get(catalog, "providers");
  if (!json_object_is_type(m_get(catalog, "schema"), json_type_int) ||
      m_int(catalog, "schema") != 1 || !json_object_is_type(providers, json_type_array))
    return false;
  size_t count = json_object_array_length(providers);
  if (!count || count > AI_MAX_PROVIDERS)
    return false;
  for (size_t i = 0; i < count; i++) {
    J *provider = json_object_array_get_idx(providers, i);
    const char *id = m_str(provider, "id"), *name = m_str(provider, "name");
    const char *url = m_str(provider, "url");
    if (!m_id(id) || !*name || strlen(name) > 80 || !m_ai_url(url))
      return false;
    for (size_t j = 0; j < i; j++) {
      J *previous = json_object_array_get_idx(providers, j);
      if (!strcmp(id, m_str(previous, "id")) || !strcmp(url, m_str(previous, "url")))
        return false;
    }
  }
  return true;
}

static J *catalog_load(struct manager *m) {
  J *cache = read_small(m, AI_CATALOG);
  J *catalog = m_get(cache, "catalog");
  if (!catalog_valid(catalog))
    catalog = NULL;
  int64_t now = time(NULL), checked = m_int(cache, "checked");
  if (checked <= 0 || checked > now || now - checked >= 6 * 3600) {
    struct buffer body = {0};
    int status = 0;
    J *remote = NULL;
    if (!m_https_probe(m, AI_CATALOG_URL, NULL, dns_now_ms() + 4000, &body, &status, NULL) &&
        status == 200 && body.data && body.size <= 12000 && !memchr(body.data, 0, body.size))
      remote = m_json_parse(body.data);
    free(body.data);
    if (!cache || !json_object_is_type(cache, json_type_object)) {
      if (cache) json_object_put(cache);
      cache = json_object_new_object();
    }
    if (catalog_valid(remote)) {
      m_add(cache, "catalog", remote);
      catalog = remote;
    } else if (remote)
      json_object_put(remote);
    m_num(cache, "checked", now);
    char path[4096];
    m_path(m, path, AI_CATALOG);
    m_json_save(path, cache);
  }
  if (catalog) json_object_get(catalog);
  if (cache) json_object_put(cache);
  if (catalog)
    return catalog;
  char builtin[4096];
  if (smartdns_ai_catalog_size >= sizeof(builtin))
    return NULL;
  memcpy(builtin, smartdns_ai_catalog, smartdns_ai_catalog_size);
  builtin[smartdns_ai_catalog_size] = 0;
  catalog = m_json_parse(builtin);
  if (catalog_valid(catalog))
    return catalog;
  if (catalog) json_object_put(catalog);
  return NULL;
}

enum evidence { AI_FAILED, AI_UNKNOWN, AI_CONFIRMED, AI_BLOCKED };
enum check_kind { AI_TRACE, AI_WEB, AI_GOOGLE_API };

static enum evidence http_evidence(enum check_kind kind, int status,
                                   const char *body, bool challenge) {
  if (kind == AI_WEB) {
    if (status >= 200 && status < 400) return AI_CONFIRMED;
    return status == 403 && challenge ? AI_UNKNOWN : AI_FAILED;
  }
  if (kind == AI_GOOGLE_API) {
    if (status == 400 && strstr(body, "API_KEY_INVALID")) return AI_CONFIRMED;
    if (strstr(body, "location is not supported")) return AI_BLOCKED;
    return status == 403 && challenge ? AI_UNKNOWN : AI_FAILED;
  }
  if (status != 200)
    return status == 403 && challenge ? AI_UNKNOWN : AI_FAILED;
  for (const char *line = body; *line;) {
    size_t n = strcspn(line, "\r\n");
    if (n == 6 && !strncmp(line, "loc=", 4) &&
        line[4] >= 'A' && line[4] <= 'Z' &&
        (line[5] == '1' || (line[5] >= 'A' && line[5] <= 'Z'))) {
      static const char restricted[][3] = {
        "RU", "BY", "CN", "HK", "MO", "IR", "KP", "CU", "SY", "T1", "XX"
      };
      for (size_t i = 0; i < sizeof(restricted) / sizeof(*restricted); i++)
        if (!strncmp(line + 4, restricted[i], 2))
          return AI_BLOCKED;
      return AI_CONFIRMED;
    }
    line += n;
    line += strspn(line, "\r\n");
  }
  return AI_UNKNOWN;
}

static enum evidence probe_service(struct manager *m, const char *domain, const char *path,
                      enum check_kind kind, struct upstream *server,
                      const struct bootstrap_servers *boot, uint8_t *wire,
                      uint64_t end, uint64_t *latency) {
  char url[384];
  snprintf(url, sizeof(url), "https://%s%s", domain, path);
  enum evidence outcomes[2] = {AI_FAILED, AI_FAILED};
  for (unsigned family = 0; family < 2; family++) {
    uint16_t type = family ? 28 : 1;
    size_t width = family ? 16 : 4;
    uint8_t question[512];
    size_t length = 0, size = dns_make_question(question, domain, type, 0);
    uint64_t current = dns_now_ms();
    if (current >= end)
      break;
    uint64_t deadline = family ? end : current + (end - current) / 2;
    struct dns_question q;
    if (upstream_exchange(server, boot, NULL, question, size, wire, &length, deadline) ||
        dns_question(wire, length, &q) || (dns_u16(wire + 2) & 15))
      continue;
    *latency += server->health.latency_ms;
    size_t pos = q.end;
    unsigned attempts = 0;
    for (unsigned i = 0; i < dns_u16(wire + 6) && attempts < 2; i++) {
      char owner[DNS_MAX_NAME], ip[INET6_ADDRSTRLEN];
      if (dns_name(wire, length, &pos, owner) || pos + 10 > length)
        break;
      unsigned rr = dns_u16(wire + pos), class_id = dns_u16(wire + pos + 2);
      unsigned bytes = dns_u16(wire + pos + 8);
      pos += 10;
      if (pos + bytes > length)
        break;
      if (rr == type && class_id == 1 && bytes == width &&
          inet_ntop(family ? AF_INET6 : AF_INET, wire + pos, ip, sizeof(ip)) &&
          m_public(ip) && dns_now_ms() < deadline) {
        attempts++;
        struct buffer body = {0};
        int status = 0;
        bool challenge = false;
        enum evidence result = AI_FAILED;
        if (!m_https_probe(m, url, ip, deadline, kind == AI_WEB ? NULL : &body, &status, &challenge))
          result = http_evidence(kind, status, body.data ? body.data : "", challenge);
        free(body.data);
        if (result > outcomes[family]) outcomes[family] = result;
        if (result == AI_CONFIRMED) {
          outcomes[family] = result;
          break;
        }
      }
      pos += bytes;
    }
  }
  return outcomes[0] > outcomes[1] ? outcomes[0] : outcomes[1];
}

static bool candidate_score(struct manager *m, const char *url, unsigned profile,
                            const struct bootstrap_servers *boot, uint8_t *wire,
                            uint64_t *latency) {
  static const char *domains[] = {"chatgpt.com", "claude.ai", "gemini.google.com"};
  struct upstream server;
  if (!m_ai_url(url) || upstream_init(&server, url))
    return false;
  server.public_only = true;
  server.short_idle = true;
  bool valid = true;
  *latency = 0;
  uint64_t end = dns_now_ms() + AI_CANDIDATE_MS;
  for (unsigned i = 0; valid && i < 3; i++) {
    if (!(profile & (1U << i))) continue;
    uint64_t deadline = dns_now_ms() + AI_PROBE_MS;
    if (deadline > end) deadline = end;
    enum evidence proof = i == 2 ?
        probe_service(m, "generativelanguage.googleapis.com", "/v1beta/models?key=smartdns-probe",
                      AI_GOOGLE_API, &server, boot, wire, deadline, latency) :
        probe_service(m, domains[i], "/cdn-cgi/trace", AI_TRACE, &server, boot, wire,
                      deadline, latency);
    if (proof != AI_CONFIRMED) {
      valid = false;
      break;
    }
    deadline = dns_now_ms() + AI_PROBE_MS;
    if (deadline > end) deadline = end;
    enum evidence web = probe_service(m, domains[i], "/", AI_WEB, &server, boot, wire,
                                      deadline, latency);
    valid = web == AI_CONFIRMED || (i != 2 && web == AI_UNKNOWN);
  }
  upstream_free(&server);
  return valid;
}

static J *scan(struct manager *m, unsigned profile, J *previous, J *catalog,
               const struct bootstrap_servers *boot, uint8_t *wire) {
  const char *url = m_str(previous, "url"), *name = m_str(previous, "name");
  int64_t failures = m_int(previous, "failures");
  const char *phase = "unavailable";
  uint64_t best = UINT64_MAX, latency = 0;
  if (*url && candidate_score(m, url, profile, boot, wire, &latency)) {
    phase = "ready";
    best = latency;
  } else if (*url && failures < 1)
    phase = "retry";
  else {
    J *providers = m_get(catalog, "providers");
    for (size_t i = 0; providers && i < json_object_array_length(providers); i++) {
      J *provider = json_object_array_get_idx(providers, i);
      const char *candidate = m_str(provider, "url");
      if (!strcmp(candidate, m_str(previous, "url"))) continue;
      if (candidate_score(m, candidate, profile, boot, wire, &latency) && latency < best) {
        phase = "ready";
        best = latency;
        url = candidate;
        name = m_str(provider, "name");
      }
    }
  }
  bool ready = !strcmp(phase, "ready");
  J *result = json_object_new_object();
  m_text(result, "phase", phase);
  if (m_ai_url(url)) {
    m_text(result, "url", url);
    m_text(result, "name", name);
  }
  if (ready) m_num(result, "latency_ms", (int64_t)best);
  m_num(result, "failures", ready ? 0 : failures < 2 ? failures + 1 : 2);
  time_t now = time(NULL);
  json_timestamp(result, "checked", now);
  m_num(result, "next", now + (ready ? 1800 : !strcmp(phase, "retry") ? 60 : 120));
  return result;
}

int m_ai_scan_main(int argc, char **argv) {
  if (argc != 5 || strlen(argv[4]) != 1 || *argv[4] < '1' ||
      *argv[4] >= '0' + DNS_AI_PROFILE_COUNT)
    return 2;
  struct manager *m = calloc(1, sizeof(*m));
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!m || !wire) {
    free(m); free(wire);
    return 1;
  }
  snprintf(m->dir, sizeof(m->dir), "%s", argv[2]);
  size_t size;
  char *config = m_read(argv[3], 1 << 20, &size);
  char boot_text[16][320], cafile[4096] = "";
  const char *boot_values[16] = {"1.1.1.1", "8.8.8.8", "[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"};
  struct bootstrap_servers boot = {boot_values, 0};
  if (config) {
    char *saved, *line = strtok_r(config, "\n", &saved);
    for (; line; line = strtok_r(NULL, "\n", &saved)) {
      if (boot.count < 16 && sscanf(line, "bootstrap %319s", boot_text[boot.count]) == 1) {
        boot_values[boot.count] = boot_text[boot.count];
        boot.count++;
      } else if (!strncmp(line, "ca_file ", 8))
        (void)sscanf(line + 8, "%4095s", cafile);
    }
    free(config);
  }
  if (!boot.count) boot.count = 4;
  int result = 1;
  if (!transport_init(*cafile ? cafile : NULL)) {
    J *state = read_small(m, AI_STATE), *catalog = catalog_load(m);
    J *row = scan(m, (unsigned)(*argv[4] - '0'), m_get(state, argv[4]), catalog, &boot, wire);
    puts(json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN));
    json_object_put(row);
    if (catalog) json_object_put(catalog);
    if (state) json_object_put(state);
    result = 0;
  }
  transport_cleanup();
  free(wire);
  free(m);
  return result;
}

static bool normal_mode(struct manager *m) {
  J *profile = m_profile(m);
  bool normal = profile && strcmp(m_str(profile, "mode"), "gateway");
  if (profile) json_object_put(profile);
  return normal;
}

int m_ai_apply_ready(struct manager *m, unsigned profiles) {
  if (!normal_mode(m)) return 0;
  if (profiles & 1U)
    return m_error(m, "Добавьте в группу DNS-AI домены ChatGPT, Claude или Gemini");
  J *state = read_small(m, AI_STATE);
  bool ready = true;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    char key[] = {(char)('0' + i), 0};
    if ((profiles & (1U << i)) && !m_ai_url(m_str(m_get(state, key), "url")))
      ready = false;
  }
  if (state) json_object_put(state);
  return ready ? 0 : m_error(m, "Подбор DNS-AI ещё не нашёл подходящий сервер. Текущий маршрут сохранён");
}

J *m_ai_status(struct manager *m) {
  J *result = json_object_new_object(), *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  J *state = NULL;
  bool loaded = false, paused = false;
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns")) continue;
    if (!loaded) {
      state = read_small(m, AI_STATE);
      paused = !m_get(m->config, "hosts_enabled") ||
               m_bool(m->config, "hosts_enabled") || !normal_mode(m);
      loaded = true;
    }
    const char *id = m_str(group, "id");
    unsigned profile = (unsigned)m_int(group_profiles, id);
    char key[] = {(char)('0' + profile), 0};
    J *row = m_copy(m_get(state, key));
    if (!row) row = json_object_new_object();
    if (paused || !m_bool(group, "enabled"))
      m_text(row, "phase", "paused");
    else if (!profile)
      m_text(row, "phase", "unsupported");
    else if (m->ai_checking == profile || !*m_str(row, "phase"))
      m_text(row, "phase", m->ai_checking == profile ? "checking" : "pending");
    m_add(result, id, row);
  }
  if (state) json_object_put(state);
  if (group_profiles) json_object_put(group_profiles);
  return result;
}

void m_ai_tick(struct manager *m) {
  pthread_mutex_lock(&m->lock);
  unsigned desired = 0;
  J *groups = m_get(m->config, "groups");
  if (m_get(m->config, "hosts_enabled") && !m_bool(m->config, "hosts_enabled")) {
    J *group_profiles = m_ai_group_profiles(m->config);
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
      J *g = json_object_array_get_idx(groups, i);
      if (m_bool(g, "ai_dns") && m_bool(g, "enabled"))
        desired |= 1U << m_int(group_profiles, m_str(g, "id"));
    }
    if (group_profiles) json_object_put(group_profiles);
  }
  char snapshot[4096];
  struct stat st;
  m_path(m, snapshot, "active.hosts");
  ino_t inode = !stat(snapshot, &st) ? st.st_ino : 0;
  if (!desired && m->ai_polled && !m->ai_applied && inode == m->ai_snapshot_inode) {
    pthread_mutex_unlock(&m->lock);
    return;
  }
  J *active = m_ipc(m, "GET", "/ai-profiles", NULL);
  unsigned applied = (unsigned)m_int(active, "profiles");
  if (active) {
    m->ai_polled = true;
    m->ai_applied = applied;
    m->ai_snapshot_inode = inode;
  }
  unsigned profiles = applied | (desired && normal_mode(m) ? desired : 0U);
  J *state = (profiles & ~1U) ? read_small(m, AI_STATE) : NULL;
  if (!json_object_is_type(state, json_type_object)) {
    if (state) json_object_put(state);
    state = NULL;
  }
  unsigned due = 0;
  int64_t earliest = INT64_MAX, now = time(NULL);
  bool reload = false;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    if (!(profiles & (1U << i))) continue;
    char key[] = {(char)('0' + i), 0};
    J *row = m_get(state, key);
    if ((applied & (1U << i)) && m_ai_url(m_str(row, "url")) &&
        strcmp(m_str(active, key), m_str(row, "url")))
      reload = true;
    int64_t next = m_int(row, "next");
    if (next > now + 1800) next = 0;
    if (next <= now && next < earliest) {
      due = i;
      earliest = next;
    }
  }
  if (active) json_object_put(active);
  if (reload) {
    J *reply = m_ipc(m, "POST", "/reload", NULL);
    if (reply) json_object_put(reply);
  }
  m->ai_checking = due;
  pthread_mutex_unlock(&m->lock);
  if (!due) {
    if (state) json_object_put(state);
    return;
  }
  char key[] = {(char)('0' + due), 0};
  char *args[] = {"/proc/self/exe", "ai-dns-scan", m->dir, m->conf, key, NULL};
  struct buffer output = {0};
  int failed = m_exec(args[0], args, &output, AI_SCAN_SECONDS);
  J *row = !failed && output.data ? m_json_parse(output.data) : NULL;
  free(output.data);
  pthread_mutex_lock(&m->lock);
  m->ai_checking = 0;
  if (!m->stop) {
    if (!state) state = json_object_new_object();
    if (!row) {
      row = m_copy(m_get(state, key));
      if (!row) row = json_object_new_object();
      m_text(row, "phase", "unavailable");
      json_timestamp(row, "checked", time(NULL));
      m_num(row, "next", time(NULL) + 120);
    }
    bool changed = strcmp(m_str(m_get(state, key), "url"), m_str(row, "url")) != 0;
    m_add(state, key, row);
    row = NULL;
    char path[4096];
    m_path(m, path, AI_STATE);
    if (!m_json_save(path, state) && changed && (applied & (1U << due))) {
      J *reply = m_ipc(m, "POST", "/reload", NULL);
      if (reply) json_object_put(reply);
    }
  }
  pthread_mutex_unlock(&m->lock);
  if (row) json_object_put(row);
  if (state) json_object_put(state);
}
