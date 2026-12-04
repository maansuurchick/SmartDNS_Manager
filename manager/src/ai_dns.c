/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define AI_CATALOG_URL "https://raw.githubusercontent.com/shurshick/SmartDNS_Manager/main/manager/dns-ai/providers.json"
#define AI_STATE "active.hosts.dns-ai.json"
#define AI_CATALOG "dns-ai-catalog.json"
#define AI_MAX_PROVIDERS 32
#define AI_MAX_ENDPOINTS 8
#define AI_MAX_CANDIDATES 128
#define AI_CATALOG_LIMIT (48U << 10)
#define AI_PROBE_MS 3500U
#define AI_GROK_PROBE_MS 6000U
#define AI_SCAN_SECONDS 120U
#define AI_HEALTH_SECONDS 300
#define AI_RETRY_SECONDS 15
#define AI_SEARCH_SECONDS 45
#define AI_ALTERNATIVE_SECONDS 1800
extern const unsigned char smartdns_ai_catalog[];
extern const size_t smartdns_ai_catalog_size;

static unsigned domain_profile(const char *domain) {
  static const struct { const char *suffix; unsigned service; } domains[] = {
    {"chatgpt.com", 1}, {"openai.com", 1}, {"oaistatic.com", 1}, {"oaiusercontent.com", 1},
    {"oaistatsig.com", 1}, {"cdn.openaimerge.com", 1}, {"chat.com", 1},
    {"claude.ai", 2}, {"claude.com", 2}, {"anthropic.com", 2}, {"claudeusercontent.com", 2},
    {"claude.app", 2}, {"claudemcpcontent.com", 2},
    {"gemini.google.com", 4}, {"gemini.google", 4}, {"bard.google.com", 4},
    {"aistudio.google.com", 4}, {"ai.studio", 4}, {"ai.google.dev", 4},
    {"makersuite.google.com", 4}, {"generativeai.google", 4}, {"generativelanguage.googleapis.com", 4},
    {"geminiweb-pa.clients.google.com", 4}, {"geminiweb-pa.clients6.google.com", 4},
    {"alkalicore-pa.clients6.google.com", 4}, {"webchannel-alkalimakersuite-pa.clients6.google.com", 4},
    {"jnn-pa.googleapis.com", 4}, {"geller-pa.googleapis.com", 4},
    {"robinfrontend-pa.googleapis.com", 4}, {"proactivebackend-pa.googleapis.com", 4},
    {"alkalimakersuite-pa.clients6.google.com", 4}, {"gemini.gstatic.com", 4},
    {"cloudaicompanion.googleapis.com", 4}, {"cloudcode-pa.googleapis.com", 4},
    {"antigravity.google", 4}, {"antigravity.google.com", 4}, {"antigravity-unleash.goog", 4},
    {"antigravity-pa.googleapis.com", 4}, {"antigravity.googleapis.com", 4},
    {"aicode.googleapis.com", 4}, {"aida.googleapis.com", 4}, {"daily-cloudcode-pa.googleapis.com", 4},
    {"antigravity-cli-auto-updater-974169037036.us-central1.run.app", 4},
    {"antigravity-hub-auto-updater-974169037036.us-central1.run.app", 4},
    {"businessaicode.googleapis.com", 4}, {"businessaicode.mtls.googleapis.com", 4},
    {"businessaicode.us.rep.googleapis.com", 4}, {"businessaicode.eu.rep.googleapis.com", 4},
    {"aiplatform.googleapis.com", 4}, {"aiplatform.mtls.googleapis.com", 4},
    {"aiplatform.us.rep.googleapis.com", 4}, {"aiplatform.eu.rep.googleapis.com", 4},
    {"discoveryengine.googleapis.com", 4}, {"discoveryengine.mtls.googleapis.com", 4},
    {"us-discoveryengine.googleapis.com", 4}, {"us-discoveryengine.mtls.googleapis.com", 4},
    {"eu-discoveryengine.googleapis.com", 4}, {"eu-discoveryengine.mtls.googleapis.com", 4},
    {"grok.com", DNS_AI_GROK}, {"grokusercontent.com", DNS_AI_GROK},
    {"accounts.x.ai", DNS_AI_GROK}, {"accounts.spacexsi.com", DNS_AI_GROK},
    {"api.x.ai", DNS_AI_GROK}, {"app-media.x.ai", DNS_AI_GROK}, {"media.x.ai", DNS_AI_GROK},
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
      if (old != DNS_AI_SERVICE_MASK)
        json_object_set_int(profile, (int)(old | domain_profile(domain)));
    }
  }
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    J *profile = m_get(result, m_str(group, "id"));
    int code = m_ai_transport(m_str(group, "ai_transport"));
    unsigned services = profile ? (unsigned)json_object_get_int(profile) : 0U;
    if (services)
      json_object_set_int(profile, (int)dns_ai_profile_id(services, code > 0 ? (unsigned)code : 0U));
  }
  return result;
}

static const char *const ai_transports[] = {"auto", "doh3", "doh", "doq", "dot"};
int m_ai_transport(const char *name) {
  if (!*name) return 0;
  for (unsigned i = 0; i < sizeof(ai_transports) / sizeof(*ai_transports); i++)
    if (!strcmp(name, ai_transports[i])) return (int)i;
  return -1;
}

static unsigned endpoint_transport(const char *url) {
  if (!strncmp(url, "h3://", 5)) return 1;
  if (!strncmp(url, "https://", 8)) return 2;
  if (!strncmp(url, "quic://", 7)) return 3;
  if (!strncmp(url, "tls://", 6)) return 4;
  return 0;
}

bool m_ai_url(const char *url) {
  if (!endpoint_transport(url) || strlen(url) > 250 || strpbrk(url, "@#?\\"))
    return false;
  struct upstream server;
  if (upstream_init(&server, url))
    return false;
  uint8_t address[16];
  bool valid = strchr(server.host, '.') && server.host[strlen(server.host) - 1] != '.' &&
               strspn(server.host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") ==
                   strlen(server.host) &&
               inet_pton(AF_INET, server.host, address) != 1 && m_domain(server.host);
  upstream_free(&server);
  return valid;
}

bool m_ai_route(const char *url, unsigned profile) {
  return profile < DNS_AI_PROFILE_COUNT && dns_ai_services(profile) && m_ai_url(url) &&
         (!dns_ai_transport(profile) || endpoint_transport(url) == dns_ai_transport(profile));
}

static bool endpoint_key(const char *url, char key[352]) {
  struct upstream server;
  if (!m_ai_url(url) || upstream_init(&server, url)) return false;
  for (char *p = server.host; *p; p++)
    if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 'a' - 'A');
  int n = snprintf(key, 352, "%u:%s:%ld", (unsigned)server.protocol, server.host,
                   strtol(server.port, NULL, 10));
  bool fits = n >= 0 && (size_t)n + strlen(server.path) < 352;
  if (fits) strcpy(key + n, server.path);
  upstream_free(&server);
  return fits;
}

static int catalog_lock(struct manager *m, const char *name) {
  char file[128], path[4096];
  snprintf(file, sizeof(file), "%.100s.lock", name);
  m_path(m, path, file);
  int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB)) {
    close(fd);
    return -1;
  }
  return fd;
}

static J *read_small(struct manager *m, const char *name) {
  char path[4096];
  m_path(m, path, name);
  size_t size;
  char *data = m_read(path, DNS_AI_STATE_LIMIT, &size);
  J *result = data && !memchr(data, 0, size) ? m_json_parse(data) : NULL;
  free(data);
  return result;
}

static bool validate_catalog(J *catalog, bool unique) {
  J *providers = m_get(catalog, "providers");
  int64_t schema = m_int(catalog, "schema");
  if (!json_object_is_type(m_get(catalog, "schema"), json_type_int) ||
      (schema != 1 && schema != 2) || !json_object_is_type(providers, json_type_array))
    return false;
  size_t count = json_object_array_length(providers), total = 0;
  if (!count || count > AI_MAX_PROVIDERS)
    return false;
  J *seen = json_object_new_object();
  bool valid = seen != NULL;
  for (size_t i = 0; valid && i < count; i++) {
    J *provider = json_object_array_get_idx(providers, i);
    const char *id = m_str(provider, "id"), *name = m_str(provider, "name");
    valid = m_id(id) && *name && strlen(name) <= 80 && !m_get(seen, id);
    if (!valid) break;
    m_flag(seen, id, true);
    J *endpoints = m_get(provider, "endpoints"), *enabled = m_get(provider, "enabled");
    if (schema == 2 && (!json_object_is_type(endpoints, json_type_array) ||
        (enabled && !json_object_is_type(enabled, json_type_boolean)))) {
      valid = false;
      break;
    }
    size_t n = schema == 2 ? json_object_array_length(endpoints) : 1;
    if (!n || n > AI_MAX_ENDPOINTS) valid = false;
    for (size_t j = 0; valid && j < n; j++) {
      J *entry = schema == 2 ? json_object_array_get_idx(endpoints, j) : provider;
      const char *url = m_str(entry, "url"), *status = m_str(entry, "status");
      if ((size_t)json_object_get_string_len(m_get(entry, "url")) != strlen(url)) {
        valid = false;
        break;
      }
      unsigned protocol = endpoint_transport(url);
      if (schema == 2)
        valid = protocol && !strcmp(ai_transports[protocol], m_str(entry, "protocol")) &&
                (!*status || !strcmp(status, "confirmed") || !strcmp(status, "experimental") ||
                 !strcmp(status, "unavailable") || !strcmp(status, "retired"));
      else {
        struct upstream server;
        valid = !m_source_url(url, &server);
        if (valid) {
          valid = !strcmp(server.path, "/dns-query");
          upstream_free(&server);
        }
      }
      char key[352];
      valid = valid && ++total <= AI_MAX_CANDIDATES && endpoint_key(url, key) &&
              (!unique || !m_get(seen, key));
      if (valid && unique) m_flag(seen, key, true);
    }
  }
  if (seen) json_object_put(seen);
  return valid;
}

static bool catalog_valid(J *catalog) { return validate_catalog(catalog, true); }

static J *builtin_catalog(void) {
  if (smartdns_ai_catalog_size > AI_CATALOG_LIMIT)
    return NULL;
  char *data = malloc(smartdns_ai_catalog_size + 1);
  if (!data) return NULL;
  memcpy(data, smartdns_ai_catalog, smartdns_ai_catalog_size);
  data[smartdns_ai_catalog_size] = 0;
  J *catalog = m_json_parse(data);
  free(data);
  if (catalog_valid(catalog)) return catalog;
  if (catalog) json_object_put(catalog);
  return NULL;
}

static J *catalog_load(struct manager *m, bool refresh, bool force) {
  int lock = refresh ? catalog_lock(m, AI_CATALOG) : -1;
  J *cache = read_small(m, AI_CATALOG);
  J *catalog = m_get(cache, "catalog");
  if (!catalog_valid(catalog)) catalog = NULL;
  int64_t now = time(NULL), checked = m_int(cache, "checked");
  if (lock >= 0 && (force || checked <= 0 || checked > now || now - checked >= 6 * 3600)) {
    struct buffer body = {0};
    int status = 0;
    J *meta = NULL, *remote = NULL;
    J *previous = catalog ? m_get(cache, "http") : NULL;
    int failed = m_fetch_dns_list(m, AI_CATALOG_URL, previous, false, &body, &meta, &status);
    if (!failed && status == 200 && body.data && body.size <= AI_CATALOG_LIMIT &&
        !memchr(body.data, 0, body.size))
      remote = m_json_parse(body.data);
    free(body.data);
    if (!json_object_is_type(cache, json_type_object)) {
      if (cache) json_object_put(cache);
      cache = json_object_new_object();
    }
    const char *message = "";
    if (catalog_valid(remote)) {
      m_add(cache, "catalog", remote);
      catalog = remote;
      remote = NULL;
      if (meta) {
        m_add(cache, "http", meta);
        meta = NULL;
      }
    } else if (failed)
      message = "Ошибка загрузки каталога";
    else if (status != 304 || !catalog)
      message = "GitHub вернул некорректный каталог";
    if (remote) json_object_put(remote);
    if (meta) json_object_put(meta);
    if (!*message) json_timestamp(cache, "updated", now);
    m_text(cache, "error", message);
    m_num(cache, "checked", now);
    char path[4096];
    m_path(m, path, AI_CATALOG);
    m_json_save(path, cache);
  }
  if (lock >= 0) close(lock);
  if (catalog) json_object_get(catalog);
  if (cache) json_object_put(cache);
  return catalog ? catalog : builtin_catalog();
}

J *m_ai_catalog_status(struct manager *m, bool refresh) {
  J *catalog = catalog_load(m, refresh, refresh);
  J *cache = read_small(m, AI_CATALOG), *result = json_object_new_object();
  m_add(result, "catalog", catalog);
  m_flag(result, "builtin", !catalog_valid(m_get(cache, "catalog")));
  m_text(result, "updated", m_str(cache, "updated"));
  m_text(result, "error", m_str(cache, "error"));
  if (cache) json_object_put(cache);
  return result;
}


enum evidence { AI_FAILED, AI_UNKNOWN, AI_CONFIRMED, AI_BLOCKED };
enum check_kind { AI_TRACE, AI_WEB, AI_GOOGLE_API, AI_GROK_APP };
static const struct {
  const char *id, *web_host, *probe_host, *probe_path;
  enum check_kind check;
  unsigned probe_ms;
} ai_services[DNS_AI_SERVICE_COUNT] = {
    {"chatgpt", "chatgpt.com", "chatgpt.com", "/cdn-cgi/trace", AI_TRACE, AI_PROBE_MS},
    {"claude", "claude.ai", "claude.ai", "/cdn-cgi/trace", AI_TRACE, AI_PROBE_MS},
    {"gemini", "gemini.google.com", "generativelanguage.googleapis.com", "/v1beta/models?key=smartdns-probe",
     AI_GOOGLE_API, AI_PROBE_MS},
    {"grok", "grok.com", "grok.com", "/rest/app-chat/conversations", AI_GROK_APP, AI_GROK_PROBE_MS},
};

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
  if (kind == AI_GROK_APP) {
    if ((status == 403 || status == 451) && strstr(body, "not available in your region"))
      return AI_BLOCKED;
    if (challenge) return AI_UNKNOWN;
    if (status != 401) return AI_FAILED;
    J *reply = m_json_parse(body);
    bool expected = m_int(reply, "code") == 16 &&
                    strstr(m_str(reply, "message"), "unauthenticated:no-credentials");
    if (reply) json_object_put(reply);
    return expected ? AI_CONFIRMED : AI_FAILED;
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

struct ai_candidate { const char *id, *name, *url; };
struct ai_probe {
  uint64_t latency, first_exchange_ms, connect_ms;
  unsigned reused;
  unsigned dns_ok, errors, timeouts, tls_ok;
  enum evidence services[DNS_AI_SERVICE_COUNT];
};

static unsigned candidate_budget(unsigned profile) {
  unsigned budget = 0;
  unsigned services = dns_ai_services(profile);
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (services & (1U << i)) budget += 2U * ai_services[i].probe_ms;
  return budget;
}

static enum evidence probe_service(struct manager *m, const char *domain, const char *path,
                      enum check_kind kind, struct upstream *server,
                      const struct bootstrap_servers *boot, uint8_t *wire,
                      uint64_t end, struct ai_probe *probe) {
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
    int exchange = upstream_exchange(server, boot, NULL, question, size, wire, &length, deadline);
    if (!probe->dns_ok && !probe->errors) probe->first_exchange_ms = dns_now_ms() - current;
    if (exchange || dns_question(wire, length, &q)) {
      probe->errors++;
      if (server->health.timed_out || dns_now_ms() >= deadline) probe->timeouts++;
      continue;
    }
    probe->dns_ok++;
    probe->reused += server->health.reused;
    probe->connect_ms += server->health.connect_ms;
    probe->latency += server->health.latency_ms;
    unsigned rcode = dns_u16(wire + 2) & 15;
    if (rcode) {
      if (rcode == 2 || rcode == 5) probe->errors++;
      continue;
    }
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
        if (!m_https_probe(m, url, ip, deadline, kind == AI_WEB ? NULL : &body, &status, &challenge)) {
          probe->tls_ok++;
          result = http_evidence(kind, status, body.data ? body.data : "", challenge);
        }
        free(body.data);
        if (result == AI_FAILED) {
          probe->errors++;
          if (dns_now_ms() >= deadline) probe->timeouts++;
        }
        if (result == AI_BLOCKED) return AI_BLOCKED;
        if (result > outcomes[family]) outcomes[family] = result;
        /* A second address can land in a different region. */
        if (kind == AI_WEB && result == AI_CONFIRMED) break;
      }
      pos += bytes;
    }
  }
  return outcomes[0] > outcomes[1] ? outcomes[0] : outcomes[1];
}

static bool candidate_score(struct manager *m, const char *url, unsigned profile,
                            const struct bootstrap_servers *boot, uint8_t *wire,
                            struct ai_probe *probe, const struct dns_question *sample,
                            bool current) {
  struct upstream server;
  memset(probe, 0, sizeof(*probe));
  if (!m_ai_route(url, profile) || upstream_init(&server, url))
    return false;
  server.public_only = true;
  server.short_idle = true;
  bool valid = true;
  unsigned services = dns_ai_services(profile);
  uint64_t end = dns_now_ms() + candidate_budget(profile);
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT && dns_now_ms() < end; i++) {
    if (!(services & (1U << i))) continue;
    uint64_t deadline = dns_now_ms() + ai_services[i].probe_ms;
    if (deadline > end) deadline = end;
    enum evidence proof = probe_service(m, ai_services[i].probe_host, ai_services[i].probe_path,
                                       ai_services[i].check, &server, boot, wire, deadline, probe);
    if (proof == AI_CONFIRMED) {
      deadline = dns_now_ms() + ai_services[i].probe_ms;
      if (deadline > end) deadline = end;
      enum evidence web = probe_service(m, ai_services[i].web_host, "/", AI_WEB, &server, boot, wire,
                                        deadline, probe);
      if (web != AI_CONFIRMED && !(ai_services[i].check != AI_GOOGLE_API && web == AI_UNKNOWN)) proof = web;
    }
    probe->services[i] = proof;
  }
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if ((services & (1U << i)) && probe->services[i] != AI_CONFIRMED) valid = false;
  if (valid && sample) {
    uint8_t q[512];
    size_t n = dns_make_question(q, sample->name, sample->type, 0), length = 0;
    valid = n && !upstream_exchange(&server, boot, NULL, q, n, wire, &length,
                                    dns_now_ms() + AI_PROBE_MS) && length >= 12;
    if (valid) {
      unsigned rcode = dns_u16(wire + 2) & 15;
      valid = rcode == 0 || (current && rcode == 3);
    }
    if (!valid) probe->errors++;
  }
  upstream_free(&server);
  return valid;
}

static size_t catalog_candidates(J *catalog, struct ai_candidate list[AI_MAX_CANDIDATES]) {
  J *providers = m_get(catalog, "providers");
  bool legacy = m_int(catalog, "schema") == 1;
  size_t count = 0;
  for (size_t i = 0; providers && i < json_object_array_length(providers); i++) {
    J *provider = json_object_array_get_idx(providers, i);
    if (m_get(provider, "enabled") && !m_bool(provider, "enabled")) continue;
    J *endpoints = m_get(provider, "endpoints");
    size_t n = legacy ? 1 : json_object_array_length(endpoints);
    for (size_t j = 0; j < n && count < AI_MAX_CANDIDATES; j++) {
      J *endpoint = legacy ? provider : json_object_array_get_idx(endpoints, j);
      if (!strcmp(m_str(endpoint, "status"), "retired")) continue;
      list[count++] = (struct ai_candidate){m_str(provider, "id"), m_str(provider, "name"),
                                            m_str(endpoint, "url")};
    }
  }
  return count;
}

static void subscription_filename(const char *id, char name[80]) {
  snprintf(name, 80, "dns-subscription-%.48s.json", id);
}

static J *subscription_cache(struct manager *m, J *source) {
  char name[80];
  subscription_filename(m_str(source, "id"), name);
  J *cache = read_small(m, name);
  if (cache && strcmp(m_str(cache, "url"), m_str(source, "url"))) {
    json_object_put(cache);
    return NULL;
  }
  return cache;
}

static J *find_subscription(struct manager *m, const char *id) {
  J *sources = m_get(m->config, "dns_subscriptions");
  if (!m_id(id) || !json_object_is_type(sources, json_type_array)) return NULL;
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i);
    if (!strcmp(m_str(source, "id"), id)) return source;
  }
  return NULL;
}

static bool append_subscription_url(J *urls, J *seen, const char *url, J *counts) {
  m_num(counts, "received", m_int(counts, "received") + 1);
  char key[352];
  if (!endpoint_key(url, key)) return true;
  if (m_get(seen, key)) {
    m_num(counts, "duplicates", m_int(counts, "duplicates") + 1);
    return true;
  }
  if (json_object_array_length(urls) >= AI_MAX_CANDIDATES) return false;
  m_flag(seen, key, true);
  json_object_array_add(urls, json_object_new_string(url));
  return true;
}

static J *parse_subscription(char *data, J *counts) {
  if (!strncmp(data, "\xef\xbb\xbf", 3)) data += 3;
  data += strspn(data, " \t\r\n");
  J *urls = json_object_new_array(), *seen = json_object_new_object();
  bool valid = true;
  if (*data == '{') {
    J *catalog = m_json_parse(data);
    valid = validate_catalog(catalog, false);
    if (valid) {
      struct ai_candidate candidates[AI_MAX_CANDIDATES];
      size_t count = catalog_candidates(catalog, candidates);
      for (size_t i = 0; i < count && valid; i++)
        valid = append_subscription_url(urls, seen, candidates[i].url, counts);
    }
    if (catalog) json_object_put(catalog);
  } else {
    char *saved = NULL;
    for (char *line = strtok_r(data, "\n", &saved); line && valid; line = strtok_r(NULL, "\n", &saved)) {
      line += strspn(line, " \t\r");
      size_t n = strlen(line);
      while (n && strchr(" \t\r", line[n - 1])) line[--n] = 0;
      if (*line && *line != '#') valid = append_subscription_url(urls, seen, line, counts);
    }
  }
  json_object_put(seen);
  if (valid && json_object_array_length(urls)) return urls;
  json_object_put(urls);
  return NULL;
}

static J *refresh_subscription(struct manager *m, J *source) {
  const char *url = m_str(source, "url");
  char name[80], path[4096];
  subscription_filename(m_str(source, "id"), name);
  int lock = catalog_lock(m, name);
  if (lock < 0) {
    m_error(m, "Подписка уже обновляется");
    return NULL;
  }
  J *cache = subscription_cache(m, source);
  if (!cache) cache = json_object_new_object();
  struct buffer body = {0};
  int code = 0;
  J *meta = NULL, *entries = NULL, *counts = json_object_new_object();
  int failed = m_fetch_dns_list(m, url, m_get(cache, "http"), false, &body, &meta, &code);
  if (!failed && code == 200 && body.data && body.size <= AI_CATALOG_LIMIT && !memchr(body.data, 0, body.size))
    entries = parse_subscription(body.data, counts);
  free(body.data);
  const char *message = "";
  if (entries) {
    m_num(cache, "received", m_int(counts, "received"));
    m_num(cache, "duplicates", m_int(counts, "duplicates"));
    m_num(cache, "valid", (int64_t)json_object_array_length(entries));
    m_add(cache, "endpoints", entries);
    m_add(cache, "http", meta);
    meta = NULL;
  } else if (failed)
    message = m->error;
  else if (code != 304 || !m_get(cache, "endpoints"))
    message = "В подписке нет корректных DNS-адресов или превышен лимит";
  json_object_put(counts);
  if (meta) json_object_put(meta);
  if (!*message) json_timestamp(cache, "updated", time(NULL));
  json_timestamp(cache, "checked", time(NULL));
  m_text(cache, "error", message);
  m_text(cache, "url", url);
  m_path(m, path, name);
  if (m_json_save(path, cache)) m_text(cache, "error", "Не удалось записать кэш подписки");
  close(lock);
  return cache;
}

J *m_dns_subscription_status(struct manager *m, const char *id, bool refresh) {
  if (*id || refresh) {
    J *source = find_subscription(m, id);
    if (!source) {
      m_error(m, "DNS-подписка не найдена");
      return NULL;
    }
    J *result = refresh ? refresh_subscription(m, source) : subscription_cache(m, source);
    if (!result && !refresh) result = json_object_new_object();
    return result;
  }
  J *sources = m_get(m->config, "dns_subscriptions"), *result = json_object_new_object();
  for (size_t i = 0; sources && i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i), *cache = subscription_cache(m, source);
    if (!cache) continue;
    json_object_object_del(cache, "endpoints");
    json_object_object_del(cache, "http");
    m_add(result, m_str(source, "id"), cache);
  }
  return result;
}

void m_dns_catalog_tick(struct manager *m) {
  char id[49] = "";
  pthread_mutex_lock(&m->lock);
  J *sources = m_get(m->config, "dns_subscriptions");
  time_t now = time(NULL), oldest = now;
  char config_path[4096];
  struct stat config_stat = {0};
  m_path(m, config_path, "config.json");
  (void)stat(config_path, &config_stat);
  for (size_t i = 0; sources && i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i);
    if (!m_bool(source, "enabled")) continue;
    char name[80], path[4096];
    struct stat st;
    subscription_filename(m_str(source, "id"), name);
    m_path(m, path, name);
    time_t updated = !stat(path, &st) && st.st_mtime <= now ? st.st_mtime : 0;
    if (updated && updated <= config_stat.st_mtime) {
      J *cache = subscription_cache(m, source);
      if (!cache) updated = 0;
      if (cache) json_object_put(cache);
    }
    if (updated < oldest && now - updated >= m_int(source, "interval_minutes") * 60) {
      oldest = updated;
      snprintf(id, sizeof(id), "%s", m_str(source, "id"));
    }
  }
  if (!*id) {
    char path[4096];
    struct stat st;
    m_path(m, path, AI_CATALOG);
    if (stat(path, &st) || st.st_mtime > now || now - st.st_mtime >= 6 * 3600)
      strcpy(id, "@catalog");
  }
  pthread_mutex_unlock(&m->lock);
  if (*id && !m->stop) {
    char *args[] = {"/proc/self/exe", "dns-catalog-refresh", m->dir, id, NULL};
    struct buffer output = {0};
    (void)m_exec(args[0], args, &output, 12);
    free(output.data);
  }
}

int m_dns_catalog_probe_main(int argc, char **argv) {
  struct upstream server;
  if (argc != 3 || !m_ai_url(argv[2]) || upstream_init(&server, argv[2])) return 2;
  server.public_only = true;
  const char *resolvers[] = {"1.1.1.1", "8.8.8.8", "[2606:4700:4700::1111]:53"};
  struct bootstrap_servers bootstrap = {resolvers, 3};
  uint8_t question[512], *answer = malloc(DNS_MAX_PACKET);
  size_t query_length = dns_make_question(question, "example.com", 1, 0), answer_length = 0;
  int result = !answer || transport_init(NULL) ||
      upstream_exchange(&server, &bootstrap, NULL, question, query_length, answer, &answer_length,
                        dns_now_ms() + 4500);
  if (!result) {
    unsigned code = dns_u16(answer + 2) & 15;
    if (code != 0 && code != 3) result = 1;
  }
  upstream_free(&server);
  transport_cleanup();
  free(answer);
  return result ? 1 : 0;
}

int m_dns_catalog_main(int argc, char **argv) {
  if (argc != 4) return 2;
  struct manager *m = calloc(1, sizeof(*m));
  if (!m) return 1;
  snprintf(m->dir, sizeof(m->dir), "%s", argv[2]);
  J *result = NULL;
  if (!strcmp(argv[3], "@catalog"))
    result = catalog_load(m, true, false);
  else {
    char path[4096];
    m_path(m, path, "config.json");
    m->config = m_json_file(path);
    J *source = find_subscription(m, argv[3]);
    if (source && m_bool(source, "enabled")) result = refresh_subscription(m, source);
    if (m->config) json_object_put(m->config);
  }
  int status = result ? 0 : 1;
  if (result) json_object_put(result);
  free(m);
  transport_cleanup();
  return status;
}


static uint64_t save_probe(J *history, const char *url, const struct ai_probe *probe,
                           unsigned profile, bool ok, time_t now) {
  static const char *const evidence[] = {"failed", "unknown", "confirmed", "blocked"};
  J *previous = m_get(history, url), *row = json_object_new_object();
  unsigned consecutive = ok ? 0 : (unsigned)m_int(previous, "consecutive") + 1U;
  if (consecutive > 6) consecutive = 6;
  int64_t successes = m_int(previous, "successes"), failures = m_int(previous, "failures");
  if (successes + failures >= 32) { successes /= 2; failures /= 2; }
  successes += ok;
  failures += !ok;
  uint64_t latency = probe->dns_ok ? probe->latency / probe->dns_ok : 0;
  m_num(row, "successes", successes);
  m_num(row, "failures", failures);
  m_num(row, "consecutive", consecutive);
  m_num(row, "until", ok ? 0 : now + (30U << consecutive));
  m_num(row, "at", now);
  m_num(row, "latency_ms", (int64_t)latency);
  m_num(row, "first_exchange_ms", (int64_t)probe->first_exchange_ms);
  m_num(row, "connect_ms", (int64_t)probe->connect_ms);
  m_num(row, "reused", probe->reused);
  m_num(row, "dns_replies", probe->dns_ok);
  m_num(row, "errors", probe->errors);
  m_num(row, "timeouts", probe->timeouts);
  m_flag(row, "encrypted_dns_ok", probe->dns_ok != 0);
  m_flag(row, "service_tls_ok", probe->tls_ok != 0);
  J *proof = json_object_new_object();
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (dns_ai_services(profile) & (1U << i)) m_text(proof, ai_services[i].id, evidence[probe->services[i]]);
  m_add(row, "services", proof);
  if (!previous && json_object_object_length(history) >= 8) {
    const char *oldest = NULL;
    int64_t timestamp = INT64_MAX;
    json_object_object_foreach(history, key, value) {
      if (m_int(value, "at") < timestamp) {
        timestamp = m_int(value, "at");
        oldest = key;
      }
    }
    if (oldest) json_object_object_del(history, oldest);
  }
  m_add(history, url, row);
  return latency + probe->connect_ms / 4U + probe->errors * 100U +
         (probe->dns_ok - probe->reused) * 2U +
         (uint64_t)(500 * failures / (successes + failures));
}

static J *scan(struct manager *m, unsigned profile, J *previous, J *catalog,
               const struct bootstrap_servers *boot, uint8_t *wire,
               const struct dns_question *sample) {
  struct ai_candidate current = { m_str(previous, "provider"), m_str(previous, "name"),
                                 m_str(previous, "url") };
  struct ai_candidate list[AI_MAX_CANDIDATES];
  size_t count = catalog_candidates(catalog, list), cursor = count ?
      (size_t)m_int(previous, "cursor") % count : 0, next_cursor = cursor;
  for (size_t i = 0; i < count; i++)
    if (!strcmp(current.url, list[i].url)) { current = list[i]; break; }
  if (!m_ai_route(current.url, profile)) current = (struct ai_candidate){"", "", ""};
  struct ai_candidate selected = current;
  J *history = m_copy(m_get(previous, "history"));
  if (!json_object_is_type(history, json_type_object)) {
    if (history) json_object_put(history);
    history = json_object_new_object();
  }
  struct ai_probe probe;
  time_t now = time(NULL);
  const char *phase = "unavailable", *reason = "no_confirmed_endpoint";
  int64_t failures = m_int(previous, "failures");
  bool current_ok = false;
  /* Leave time for the last candidate and for returning the new cursor to the parent. */
  uint64_t last_start = dns_now_ms() + AI_SCAN_SECONDS * 1000U -
                        candidate_budget(profile) - AI_PROBE_MS - 5000U;
  if (*current.url) {
    current_ok = candidate_score(m, current.url, profile, boot, wire, &probe, sample, true);
    save_probe(history, current.url, &probe, profile, current_ok, now);
    if (current_ok) { phase = "ready"; reason = "reconfirmed"; }
    else if (!failures && !sample) { phase = "retry"; reason = "checking_failure"; }
  }
  int64_t next_alternative = m_int(previous, "next_alternative");
  if (next_alternative > now + AI_ALTERNATIVE_SECONDS) next_alternative = 0;
  if (strcmp(phase, "retry") && count && (!current_ok || next_alternative <= now)) {
    unsigned budget = current_ok ? 1 : *current.url ? 4 : 8;
    unsigned passes = *current.id ? 2 : 1;
    if (current_ok) next_alternative = now + AI_ALTERNATIVE_SECONDS;
    for (unsigned pass = 0; pass < passes && budget; pass++) {
      uint64_t best = UINT64_MAX;
      for (size_t i = 0; i < count && budget && dns_now_ms() < last_start; i++) {
        size_t index = (cursor + i) % count;
        struct ai_candidate candidate = list[index];
        bool same_provider = *current.id && !strcmp(current.id, candidate.id);
        int64_t until = m_int(m_get(history, candidate.url), "until");
        if ((passes == 2 && same_provider != (pass == 0)) ||
            !strcmp(candidate.url, current.url) ||
            (until > now && until <= now + 1920) || !m_ai_route(candidate.url, profile))
          continue;
        budget--;
        next_cursor = (index + 1) % count;
        bool ok = candidate_score(m, candidate.url, profile, boot, wire, &probe, sample, false);
        uint64_t score = save_probe(history, candidate.url, &probe, profile, ok, now);
        if (!current_ok && ok && score < best) {
          phase = "ready";
          reason = same_provider ? "another_transport" : *current.url ? "another_provider" : "first_choice";
          best = score;
          selected = candidate;
          if (*current.url) break;
        }
      }
      if (best != UINT64_MAX) break;
    }
  }
  bool ready = !strcmp(phase, "ready"), switched = strcmp(current.url, selected.url) != 0;
  J *result = json_object_new_object();
  m_text(result, "phase", phase);
  m_text(result, "reason", reason);
  if (*selected.url) {
    m_text(result, "url", selected.url);
    m_text(result, "name", selected.name);
    m_text(result, "provider", selected.id);
    m_text(result, "transport", ai_transports[endpoint_transport(selected.url)]);
    J *record = m_get(history, selected.url);
    if (record) {
      m_num(result, "latency_ms", m_int(record, "latency_ms"));
      m_add(result, "probe", json_object_get(record));
    }
  }
  if (switched) json_timestamp(result, "switched", now);
  else if (*m_str(previous, "switched")) m_text(result, "switched", m_str(previous, "switched"));
  if (!switched && *m_str(previous, "switch_reason"))
    m_text(result, "switch_reason", m_str(previous, "switch_reason"));
  else if (switched) m_text(result, "switch_reason", reason);
  m_add(result, "history", history);
  m_num(result, "cursor", (int64_t)next_cursor);
  m_num(result, "next_alternative", next_alternative);
  m_num(result, "failures", ready ? 0 : failures < 2 ? failures + 1 : 2);
  json_timestamp(result, "checked", now);
  m_num(result, "next", time(NULL) + (ready ? AI_HEALTH_SECONDS :
        !strcmp(phase, "retry") ? AI_RETRY_SECONDS : AI_SEARCH_SECONDS));
  return result;
}


int m_ai_scan_main(int argc, char **argv) {
  unsigned profile = (argc == 5 || argc == 7) ? dns_ai_profile(argv[4]) : 0;
  if (!profile || profile >= DNS_AI_PROFILE_COUNT)
    return 2;
  struct dns_question sample = {0};
  if (argc == 7) {
    char *end;
    long type = strtol(argv[6], &end, 10);
    uint8_t q[512];
    if (*end || type <= 0 || type > UINT16_MAX ||
        !dns_make_question(q, argv[5], (uint16_t)type, 0)) return 2;
    snprintf(sample.name, sizeof(sample.name), "%s", argv[5]);
    sample.type = (uint16_t)type;
  }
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
    J *state = read_small(m, AI_STATE), *catalog = catalog_load(m, false, false);
    J *row = scan(m, profile, m_get(state, argv[4]), catalog, &boot, wire,
                  argc == 7 ? &sample : NULL);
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

int m_ai_apply_ready(struct manager *m, struct dns_ai_profiles profiles) {
  if (!normal_mode(m)) return 0;
  if (dns_ai_profiles_have(profiles, 0))
    return m_error(m, "Добавьте в группу DNS-AI домены ChatGPT, Claude, Gemini или Grok");
  J *state = read_small(m, AI_STATE);
  bool ready = true;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    if (dns_ai_profiles_have(profiles, i) && !m_ai_route(m_str(m_get(state, key), "url"), i))
      ready = false;
  }
  if (state) json_object_put(state);
  return ready ? 0 : m_error(m, "Подбор DNS-AI ещё не нашёл подходящий сервер. Текущий маршрут сохранён");
}

J *m_ai_status(struct manager *m) {
  J *result = json_object_new_object(), *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  J *state = NULL, *active = NULL;
  bool loaded = false, paused = false;
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns")) continue;
    if (!loaded) {
      state = read_small(m, AI_STATE);
      paused = !m_get(m->config, "hosts_enabled") ||
               m_bool(m->config, "hosts_enabled") || !normal_mode(m);
      if (!paused) active = m_ipc(m, "GET", "/ai-profiles", NULL);
      loaded = true;
    }
    const char *id = m_str(group, "id");
    unsigned profile = (unsigned)m_int(group_profiles, id);
    char key[12];
    snprintf(key, sizeof(key), "%u", profile);
    J *saved = m_get(state, key), *row = json_object_new_object();
    static const char *fields[] = {"url","name","phase","checked","switched","switch_reason","transport","probe"};
    for (size_t j = 0; j < sizeof(fields) / sizeof(*fields); j++) {
      J *value = m_get(saved, fields[j]);
      if (value) m_add(row, fields[j], json_object_get(value));
    }
    const char *active_url = m_str(active, key);
    if (*active_url) {
      m_text(row, "active_url", active_url);
      m_text(row, "active_transport", ai_transports[endpoint_transport(active_url)]);
    }
    J *history = m_get(saved, "history"), *alternatives = json_object_new_array();
    if (json_object_is_type(history, json_type_object)) {
      time_t now = time(NULL);
      json_object_object_foreach(history, url, probe) {
        if (!strcmp(url, m_str(saved, "url")) || m_int(probe, "consecutive") ||
            !m_int(probe, "successes") || now-m_int(probe, "at") > 7200)
          continue;
        J *alt = json_object_new_object();
        m_text(alt, "url", url);
        m_text(alt, "transport", ai_transports[endpoint_transport(url)]);
        json_object_array_add(alternatives, alt);
      }
    }
    m_add(row, "alternatives", alternatives);
    if (paused || !m_bool(group, "enabled"))
      m_text(row, "phase", "paused");
    else if (!profile)
      m_text(row, "phase", "unsupported");
    else if (m->ai_checking == profile || !*m_str(row, "phase"))
      m_text(row, "phase", m->ai_checking == profile ? "checking" : "pending");
    m_add(result, id, row);
  }
  if (state) json_object_put(state);
  if (active) json_object_put(active);
  if (group_profiles) json_object_put(group_profiles);
  return result;
}

void m_ai_tick(struct manager *m) {
  pthread_mutex_lock(&m->lock);
  struct dns_ai_profiles desired = {0};
  J *groups = m_get(m->config, "groups");
  if (m_get(m->config, "hosts_enabled") && !m_bool(m->config, "hosts_enabled")) {
    J *group_profiles = m_ai_group_profiles(m->config);
    for (size_t i = 0; i < json_object_array_length(groups); i++) {
      J *g = json_object_array_get_idx(groups, i);
      if (m_bool(g, "ai_dns") && m_bool(g, "enabled"))
        dns_ai_profiles_add(&desired, (unsigned)m_int(group_profiles, m_str(g, "id")));
    }
    if (group_profiles) json_object_put(group_profiles);
  }
  char snapshot[4096];
  struct stat st;
  m_path(m, snapshot, "active.hosts");
  ino_t inode = !stat(snapshot, &st) ? st.st_ino : 0;
  if (!(desired.legacy || desired.grok) && m->ai_polled && !(m->ai_applied.legacy || m->ai_applied.grok) &&
      inode == m->ai_snapshot_inode) {
    pthread_mutex_unlock(&m->lock);
    return;
  }
  J *active = m_ipc(m, "GET", "/ai-profiles", NULL);
  struct dns_ai_profiles applied = {(uint64_t)m_int(active, "profiles"), (uint64_t)m_int(active, "profiles_grok")};
  if (active) {
    m->ai_polled = true;
    m->ai_applied = applied;
    m->ai_snapshot_inode = inode;
  }
  struct dns_ai_profiles profiles = applied;
  if ((desired.legacy || desired.grok) && normal_mode(m)) {
    profiles.legacy |= desired.legacy;
    profiles.grok |= desired.grok;
  }
  J *state = ((profiles.legacy & ~UINT64_C(1)) || profiles.grok) ? read_small(m, AI_STATE) : NULL;
  if (!json_object_is_type(state, json_type_object)) {
    if (state) json_object_put(state);
    state = NULL;
  }
  unsigned due = 0;
  char sample_name[DNS_MAX_NAME] = "", sample_type[8] = "";
  uint64_t clock_ms = dns_now_ms();
  int64_t earliest = INT64_MAX, now = time(NULL);
  bool reload = false;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    if (!dns_ai_profiles_have(profiles, i)) continue;
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    J *row = m_get(state, key);
    if (dns_ai_profiles_have(applied, i) && m_ai_route(m_str(row, "url"), i) &&
        strcmp(m_str(active, key), m_str(row, "url")))
      reload = true;
    int64_t next = m_int(row, "next");
    if (next > now + AI_HEALTH_SECONDS) next = 0;
    J *sample = m_get(m_get(active, "errors"), key);
    if (strcmp(m_str(active, key), m_str(row, "url"))) sample = NULL;
    uint64_t observed = (uint64_t)m_int(sample, "at_ms");
    if (next > now && observed > m->ai_checked_ms[i] &&
        clock_ms - m->ai_checked_ms[i] >= AI_RETRY_SECONDS * 1000U)
      next = now;
    if (next <= now && next < earliest) {
      due = i;
      earliest = next;
      snprintf(sample_name, sizeof(sample_name), "%s", m_str(sample, "name"));
      snprintf(sample_type, sizeof(sample_type), "%u", (unsigned)(uint16_t)m_int(sample, "type"));
    }
  }
  if (active) json_object_put(active);
  if (reload) {
    J *reply = m_ipc(m, "POST", "/reload", NULL);
    if (reply) json_object_put(reply);
  }
  m->ai_checking = due;
  if (due) m->ai_checked_ms[due] = clock_ms;
  pthread_mutex_unlock(&m->lock);
  if (!due) {
    if (state) json_object_put(state);
    return;
  }
  char key[12];
  snprintf(key, sizeof(key), "%u", due);
  char *args[] = {"/proc/self/exe", "ai-dns-scan", m->dir, m->conf, key,
                  *sample_name ? sample_name : NULL, sample_type, NULL};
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
      m_num(row, "next", time(NULL) + AI_RETRY_SECONDS);
    }
    bool changed = strcmp(m_str(m_get(state, key), "url"), m_str(row, "url")) != 0;
    m_add(state, key, row);
    row = NULL;
    char path[4096];
    m_path(m, path, AI_STATE);
    size_t size = 0;
    const char *packed = json_object_to_json_string_length(state, JSON_C_TO_STRING_PLAIN, &size);
    if (packed && size <= DNS_AI_STATE_LIMIT && !m_write(path, packed, size) &&
        changed && dns_ai_profiles_have(applied, due)) {
      J *reply = m_ipc(m, "POST", "/reload", NULL);
      if (reply) json_object_put(reply);
    }
  }
  pthread_mutex_unlock(&m->lock);
  if (row) json_object_put(row);
  if (state) json_object_put(state);
}
