/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fake_dns(struct upstream *, const struct bootstrap_servers *, const char *,
                    const uint8_t *, size_t, uint8_t[DNS_MAX_PACKET], size_t *, uint64_t);
static int fake_https(struct manager *, const char *, const char *, uint64_t,
                      struct buffer *, int *, bool *);
static int fake_exec(const char *, char *const[], struct buffer *, unsigned);
static J *fake_ipc(struct manager *, const char *, const char *, J *);
static J *fake_profile(struct manager *);
static int fake_list(struct manager *, const char *, J *, bool, struct buffer *, J **, int *);
static uint64_t fake_now(void) { return 60000; }
#define dns_now_ms fake_now
#define upstream_exchange fake_dns
#define m_https_probe fake_https
#define m_exec fake_exec
#define m_ipc fake_ipc
#define m_profile fake_profile
#define m_fetch_dns_list fake_list
#include "../../manager/src/ai_dns.c"
#undef dns_now_ms
#undef upstream_exchange
#undef m_https_probe
#undef m_exec
#undef m_ipc
#undef m_profile
#undef m_fetch_dns_list

static const char fast[] = "https://fast.example.net/dns-query";
static const char full[] = "https://full.example.net/dns-query";
static const char reserve[] = "https://reserve.example.net/dns-query";
static unsigned ipv6_checks, scans, reloads;
static bool full_down, reserve_down, ipv6_only, ipv6_block, service_down;
static uint64_t signal_ms;
static unsigned sample_rcode;
static bool mixed_region;
static enum evidence grok_evidence=AI_CONFIRMED;
static const char sample_name[] = "ws.chatgpt.com";
static const char *running_url = "";
static const char grok_url[] = "tls://grok.example.net";
static bool grok_phase;
static unsigned fetched;
static const char catalog_fixture[] = "{\"schema\":2,\"providers\":[{\"id\":\"full\",\"name\":\"Full\","
    "\"endpoints\":[{\"protocol\":\"doh\",\"url\":\"https://full.example.net/dns-query\"}]}]}";

static int fake_dns(struct upstream *server, const struct bootstrap_servers *boot, const char *ca,
                    const uint8_t *query, size_t size, uint8_t wire[DNS_MAX_PACKET],
                    size_t *length, uint64_t deadline) {
    (void)boot; (void)ca; (void)deadline;
    struct dns_question question;
    assert(server->public_only && !dns_question(query, size, &question));
    bool v6 = question.type == 28;
    if (v6) ipv6_checks++;
    bool first = !strcmp(server->url, fast), preferred = !strcmp(server->url, full);
    if ((first && !strcmp(question.name, "generativelanguage.googleapis.com")) ||
        (preferred && full_down) || (!first && !preferred && reserve_down) || (ipv6_only && !v6))
        return -1;
    memcpy(wire, query, size);
    if (preferred && !strcmp(question.name, sample_name) && sample_rcode) {
        dns_put16(wire + 2, (uint16_t)(0x8180 | sample_rcode));
        *length = size;
        return 0;
    }
    dns_put16(wire + 2, 0x8180);
    dns_put16(wire + 6, 1);
    dns_put16(wire + size, 0xc00c);
    dns_put16(wire + size + 2, question.type);
    dns_put16(wire + size + 4, 1);
    dns_put32(wire + size + 6, 60);
    dns_put16(wire + size + 10, v6 ? 16 : 4);
    const char *address = preferred ? (v6 ? "2606:4700:4700::1001" : "1.0.0.1") :
                                      (v6 ? "2606:4700:4700::1111" : "1.1.1.1");
    assert(inet_pton(v6 ? AF_INET6 : AF_INET, address,
                      wire + size + 12) == 1);
    *length = size + 12 + (v6 ? 16 : 4);
    if (mixed_region && !v6 && !strcmp(question.name, "chatgpt.com")) {
        memcpy(wire + *length, wire + size, 16);
        assert(inet_pton(AF_INET, "8.8.8.8", wire + *length + 12) == 1);
        dns_put16(wire + 6, 2);
        *length += 16;
    }
    server->health.latency_ms = first ? 1 : preferred ? 10 : 30;
    return 0;
}

static int fake_https(struct manager *m, const char *url, const char *ip, uint64_t end,
                      struct buffer *body, int *status, bool *challenge) {
    (void)m; (void)end;
    assert(m_public(ip));
    if (service_down && strstr(url, "chatgpt.com") &&
        (!strcmp(ip, "1.0.0.1") || strstr(ip, "::1001"))) {
        *status = 503;
        return 0;
    }
    if (strstr(url, "/cdn-cgi/trace")) {
        *status = 200;
        const char *text = ((ipv6_block && strchr(ip, ':')) || (mixed_region && !strcmp(ip, "8.8.8.8")))
                            ? "loc=RU\n" : "loc=DE\n";
        assert(!m_buffer(body, text, strlen(text)));
    } else if (strstr(url, "generativelanguage.googleapis.com")) {
        *status = 400;
        assert(!m_buffer(body, "API_KEY_INVALID", 15));
    } else if (strstr(url, "grok.com/rest/app-chat/conversations")) {
        const char *reply = "{\"code\":16,\"message\":\"No credentials presented. [WKE=unauthenticated:no-credentials]\"}";
        *status = 401;
        if (grok_evidence == AI_BLOCKED) {
            *status = 403;
            reply = "<p>This service is not available in your region.</p>";
        } else if (grok_evidence == AI_UNKNOWN) {
            *status = 403;
            *challenge = true;
            reply = "<title>Just a moment...</title>";
        } else if (grok_evidence == AI_FAILED) reply = "{\"error\":\"unauthorized\"}";
        assert(!m_buffer(body, reply, strlen(reply)));
    } else {
        assert(!body);
        *status = 403;
        *challenge = true;
        if (strstr(url, "gemini.google.com") || strstr(url, "grok.com")) {
            *status = 200;
            *challenge = false;
        }
    }
    return 0;
}

static int fake_exec(const char *path, char *const args[], struct buffer *out, unsigned limit) {
    assert(!strcmp(path, "/proc/self/exe") && !strcmp(args[1], "ai-dns-scan") &&
           !strcmp(args[4], grok_phase ? "79" : "7") && limit == AI_SCAN_SECONDS);
    scans++;
    if (signal_ms) assert(args[5] && !strcmp(args[5], sample_name) && !strcmp(args[6], "65"));
    else assert(!args[5]);
    J *row = json_object_new_object();
    m_text(row, "url", grok_phase ? grok_url : full);
    m_text(row, "phase", "ready");
    m_num(row, "next", time(NULL) + AI_HEALTH_SECONDS);
    const char *data = json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN);
    int result = m_buffer(out, data, strlen(data));
    json_object_put(row);
    return result;
}

static J *fake_ipc(struct manager *m, const char *method, const char *path, J *body) {
    (void)m; (void)method; (void)body;
    J *reply = json_object_new_object();
    if (!strcmp(path, "/ai-profiles")) {
        m_num(reply, "profiles", 1U << 7);
        m_text(reply, "7", running_url);
        if (grok_phase) m_num(reply, "profiles_grok", UINT64_C(1) << 39);
        if (signal_ms) {
            J *errors = json_object_new_object(), *sample = json_object_new_object();
            m_text(sample, "name", sample_name);
            m_num(sample, "type", 65);
            m_num(sample, "at_ms", (int64_t)signal_ms);
            m_add(errors, "7", sample);
            m_add(reply, "errors", errors);
        }
    } else {
        assert(!strcmp(path, "/reload"));
        reloads++;
        running_url = full;
    }
    return reply;
}

static J *fake_profile(struct manager *m) {
    (void)m;
    return m_json_parse("{\"mode\":\"normal\"}");
}

static int fake_list(struct manager *m, const char *url, J *previous, bool force,
                     struct buffer *body, J **metadata, int *code) {
    (void)m;
    assert(!strcmp(url, AI_CATALOG_URL) && !force);
    fetched++;
    *metadata = json_object_new_object();
    m_text(*metadata, "etag", "fixture-etag");
    assert(fetched == 1 || !strcmp(m_str(previous, "etag"), "fixture-etag"));
    if (fetched == 3) {
        *code = 304;
        return 0;
    }
    if (fetched == 4) return -1;
    *code = 200;
    const char *data = fetched == 1 ? catalog_fixture : "{\"schema\":2,\"providers\":[]}";
    return m_buffer(body, data, strlen(data));
}

int main(void) {
    struct dns_question sample = {.type=65, .class_id=1};
    strcpy(sample.name, sample_name);
    struct ai_failures *signal = NULL;
    ai_note_reply(&signal, &sample, 3, 1000);
    assert(!signal);
    ai_note_reply(&signal, &sample, -1, 2000);
    ai_note_reply(&signal, &sample, 2, 3000);
    assert(!ai_recent_failures(signal, 3000));
    ai_note_reply(&signal, &sample, 5, 4000);
    assert(ai_recent_failures(signal, 4000) && !ai_recent_failures(signal, 65000));
    ai_note_reply(&signal, &sample, 2, 70000);
    assert(!ai_recent_failures(signal, 70000));
    ai_note_reply(&signal, &sample, 0, 71000);
    assert(!signal);
    struct manager m = {0};
    struct bootstrap_servers boot = {0};
    uint8_t *wire = malloc(DNS_MAX_PACKET);
    assert(wire);
    J *catalog = m_json_parse("{\"schema\":1,\"providers\":["
        "{\"id\":\"fast\",\"name\":\"Fast\",\"url\":\"https://fast.example.net/dns-query\"},"
        "{\"id\":\"full\",\"name\":\"Full\",\"url\":\"https://full.example.net/dns-query\"},"
        "{\"id\":\"reserve\",\"name\":\"Reserve\",\"url\":\"https://reserve.example.net/dns-query\"}]}");
    assert(catalog_valid(catalog) && !m_ai_url("https://127.0.0.1/dns-query") &&
           m_ai_url("https://example.net:8443/dns-query") && !m_ai_url("https://example.net/dns-query?x=1"));
    assert(domain_profile("*.openai.com") == 1 && domain_profile("notopenai.com") == 0 &&
           domain_profile("api.anthropic.com") == 2 && domain_profile("generativelanguage.googleapis.com") == 4);
    assert(domain_profile("*.oaistatsig.com") == 1 && domain_profile("cdn.openaimerge.com") == 1 &&
           domain_profile("bridge.claudeusercontent.com") == 2 && domain_profile("gemini.gstatic.com") == 4 &&
           domain_profile("cloudaicompanion.googleapis.com") == 4 && domain_profile("cloudcode-pa.googleapis.com") == 4 &&
           domain_profile("accounts.google.com") == 0);
    assert(domain_profile("www.chat.com") == 1 && domain_profile("ws.chatgpt.com") == 1 &&
           domain_profile("notchat.com") == 0);
    assert(domain_profile("*.livepreview.claude.app") == 2 && domain_profile("*.claudemcpcontent.com") == 2);
    assert(domain_profile("*.antigravity.google.com") == 4 && domain_profile("aicode.googleapis.com") == 4 &&
           domain_profile("daily-cloudcode-pa.googleapis.com") == 4 &&
           domain_profile("businessaicode.eu.rep.googleapis.com") == 4 &&
           domain_profile("aiplatform.us.rep.googleapis.com") == 4 &&
           domain_profile("us-discoveryengine.mtls.googleapis.com") == 4);
    assert(domain_profile("antigravity-cli-auto-updater-974169037036.us-central1.run.app") == 4 &&
           domain_profile("other.us-central1.run.app") == 0 && domain_profile("storage.googleapis.com") == 0 &&
           domain_profile("oauth2.googleapis.com") == 0 && domain_profile("mail.google.com") == 0);
    assert(http_evidence(AI_TRACE, 200, "loc=RU\n", false) == AI_BLOCKED &&
           http_evidence(AI_TRACE, 200, "xloc=DE\n", false) == AI_UNKNOWN &&
           http_evidence(AI_WEB, 403, "", true) == AI_UNKNOWN &&
           http_evidence(AI_GOOGLE_API, 400, "location is not supported", false) == AI_BLOCKED);

    J *row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full) && !strcmp(m_str(row, "phase"), "ready") && ipv6_checks);
    service_down = true;
    J *check = scan(&m, 7, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(check, "phase"), "retry") &&
           m_int(check,"next") <= time(NULL) + AI_RETRY_SECONDS);
    J *alternative = scan(&m, 7, check, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(alternative, "url"), reserve));
    json_object_put(alternative);
    service_down = false;
    alternative = scan(&m, 7, check, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(alternative, "url"), full) && !strcmp(m_str(alternative,"phase"),"ready"));
    json_object_put(alternative);
    json_object_put(check);
    for (sample_rcode = 2; sample_rcode <= 5; sample_rcode += 3) {
        J *replacement = scan(&m, 7, row, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(replacement, "url"), reserve));
        json_object_put(replacement);
        reserve_down = true;
        replacement = scan(&m, 7, row, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(replacement, "url"), full) &&
               !strcmp(m_str(replacement, "phase"), "unavailable"));
        json_object_put(replacement);
        reserve_down = false;
    }
    sample_rcode = 3;
    J *recovered = scan(&m, 7, row, catalog, &boot, wire, &sample);
    assert(!strcmp(m_str(recovered, "url"), full) && !strcmp(m_str(recovered,"phase"),"ready"));
    json_object_put(recovered);
    sample_rcode = 0;
    full_down = true;
    J *retry = scan(&m, 7, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(retry, "url"), full) && !strcmp(m_str(retry, "phase"), "retry"));
    json_object_put(row);
    row = scan(&m, 7, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), reserve));
    json_object_put(row);
    reserve_down = true;
    row = scan(&m, 7, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full) && !strcmp(m_str(row, "phase"), "unavailable"));
    json_object_put(row);
    json_object_put(retry);
    full_down = reserve_down = false;
    ipv6_only = true;
    row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full));
    json_object_put(row);
    ipv6_only = false;
    ipv6_block = true;
    row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!*m_str(row, "url"));
    json_object_put(row);
    ipv6_block = false;
    mixed_region = true;
    row = scan(&m, 1, NULL, catalog, &boot, wire, NULL);
    assert(!*m_str(row, "url"));
    json_object_put(row);
    mixed_region = false;
    json_object_put(catalog);
    assert(dns_ai_profile("0") == 0 && dns_ai_profile("39") == 39);
    assert(dns_ai_profile("40") == 40 && dns_ai_profile("64") == 64 && dns_ai_profile("79") == 79 &&
           dns_ai_profile("80") == DNS_AI_PROFILE_COUNT && dns_ai_profile("32") == DNS_AI_PROFILE_COUNT &&
           dns_ai_profile("07") == DNS_AI_PROFILE_COUNT);
    assert(dns_ai_profile_id(7, 4) == 39 && dns_ai_profile_id(8, 3) == 64 && dns_ai_services(79) == 15);
    assert(m_ai_route("quic://resolver.example.net", 64) &&
           !m_ai_route("https://resolver.example.net/dns-query", 64));
    assert(domain_profile("*.grok.com") == DNS_AI_GROK && domain_profile("assets.grokusercontent.com") == DNS_AI_GROK &&
           domain_profile("accounts.spacexsi.com") == DNS_AI_GROK && domain_profile("us.api.x.ai") == DNS_AI_GROK &&
           !domain_profile("notgrok.com") && !domain_profile("x.com"));
    J *groups = m_json_parse("{\"groups\":[{\"id\":\"mixed\",\"ai_dns\":true,\"ai_transport\":\"doq\"},"
        "{\"id\":\"previous\",\"ai_dns\":true,\"ai_transport\":\"dot\"}],\"rule_groups\":{"
        "\"*.grok.com\":\"mixed\",\"*.chatgpt.com\":\"mixed\",\"claude.ai\":\"previous\"}}");
    J *group_profiles = m_ai_group_profiles(groups);
    assert(m_int(group_profiles, "mixed") == 65 && m_int(group_profiles, "previous") == 34);
    json_object_put(group_profiles);
    json_object_put(groups);
    struct ai_probe grok;
    for (unsigned proof = AI_FAILED; proof <= AI_BLOCKED; proof++) {
        grok_evidence = (enum evidence)proof;
        assert(candidate_score(&m, full, 40, &boot, wire, &grok, NULL, false) == (proof == AI_CONFIRMED));
        assert(grok.services[3] == (enum evidence)proof);
        assert(candidate_score(&m, full, 41, &boot, wire, &grok, NULL, false) == (proof == AI_CONFIRMED));
        assert(grok.services[0] == AI_CONFIRMED);
    }
    grok_evidence = AI_CONFIRMED;
    assert(m_ai_route("h3://resolver.example.net:9443/dns-query", 9));
    assert(!m_ai_route("https://resolver.example.net/dns-query", 9));
    assert(!m_ai_url("h3://resolver.example.net") && !m_ai_url("h3://resolver.example.net:0/dns-query") &&
           !m_ai_url("h3://resolver.example.net/") && !m_ai_url("h3://[::1]/dns-query") &&
           !m_ai_url("h3://user@resolver.example.net/dns-query") && !m_ai_url("h3://resolver.example.net/dns-query#fragment"));
    const char *h3_url = "h3://full.example.net/dns-query";
    catalog = m_json_parse(
        "{\"schema\":2,\"providers\":["
        "{\"id\":\"full\",\"name\":\"Full\",\"endpoints\":["
        "{\"protocol\":\"doh3\",\"url\":\"h3://full.example.net/dns-query\"},"
        "{\"protocol\":\"doh\",\"url\":\"https://full.example.net/dns-query\"}]}]}");
    assert(catalog_valid(catalog));
    assert(!m_ai_transport("auto") && m_ai_transport("dot") == 4 && m_ai_transport("udp") < 0);
    ipv6_block = false;
    row = scan(&m, 9, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), h3_url));
    reserve_down = true;
    retry = scan(&m, 1, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(retry, "phase"), "retry"));
    J *fallback = scan(&m, 1, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(fallback, "url"), full) &&
           !strcmp(m_str(fallback, "switch_reason"), "another_transport"));
    json_object_put(fallback);
    json_object_put(retry);
    json_object_put(row);
    json_object_put(catalog);
    free(wire);

    J *counts = json_object_new_object();
    char list[] = "# DNS\r\n h3://DNS.example.net/dns-query \r\nh3://dns.example.net:443/dns-query\n"
                  "tls://dns.example.net\nhttps://127.0.0.1/dns-query\n";
    J *urls = parse_subscription(list, counts);
    assert(json_object_array_length(urls) == 2 && m_int(counts, "duplicates") == 1 &&
           m_int(counts, "received") == 4);
    json_object_put(urls);
    char malformed[] = "{\"schema\":3,\"providers\":[]}";
    assert(!parse_subscription(malformed, counts));
    json_object_put(counts);

    char directory[] = "/tmp/sdm-ai-test.XXXXXX";
    assert(mkdtemp(directory));
    snprintf(m.dir, sizeof(m.dir), "%s", directory);
    assert(!pthread_mutex_init(&m.lock, NULL));
    for (unsigned attempt = 0; attempt < 4; attempt++) {
        J *result = m_ai_catalog_status(&m, true);
        assert(!m_bool(result, "builtin") && *m_str(result, "updated"));
        assert((!*m_str(result, "error")) == (attempt == 0 || attempt == 2));
        J *expected = m_json_parse(catalog_fixture);
        assert(json_object_equal(m_get(result, "catalog"), expected));
        json_object_put(expected);
        json_object_put(result);
    }
    assert(fetched == 4);
    m.config = m_json_parse("{\"hosts_enabled\":false,\"groups\":["
        "{\"id\":\"ai\",\"enabled\":true,\"ai_dns\":true}],"
        "\"rule_groups\":{\"chatgpt.com\":\"ai\",\"*.claude.ai\":\"ai\",\"gemini.google.com\":\"ai\"}}");
    struct dns_ai_profiles profiles = {.legacy = UINT64_C(1) << 7};
    assert(m_ai_apply_ready(&m, profiles));
    m_ai_tick(&m);
    assert(!m_ai_apply_ready(&m, profiles) && scans == 1 && reloads == 1);
    m_ai_tick(&m);
    assert(scans == 1 && reloads == 1);
    m.ai_checked_ms[7] = 0;
    signal_ms = fake_now();
    m_ai_tick(&m);
    assert(scans == 2 && reloads == 1);
    m_ai_tick(&m);
    assert(scans == 2 && reloads == 1);
    J *status = m_ai_status(&m);
    assert(!strcmp(m_str(m_get(status, "ai"), "phase"), "ready"));
    json_object_put(status);
    json_object_put(m.config);
    m.config = m_json_parse("{\"hosts_enabled\":false,\"groups\":["
        "{\"id\":\"mixed\",\"enabled\":true,\"ai_dns\":true,\"ai_transport\":\"dot\"}],"
        "\"rule_groups\":{\"chatgpt.com\":\"mixed\",\"claude.ai\":\"mixed\","
        "\"gemini.google.com\":\"mixed\",\"grok.com\":\"mixed\"}}");
    signal_ms = 0;
    grok_phase = true;
    dns_ai_profiles_add(&profiles, 79);
    assert(m_ai_apply_ready(&m, profiles));
    m_ai_tick(&m);
    assert(scans == 3 && reloads == 2 && !m_ai_apply_ready(&m, profiles));
    J *stored = read_small(&m, AI_STATE);
    assert(!strcmp(m_str(m_get(stored, "7"), "url"), full) &&
           !strcmp(m_str(m_get(stored, "79"), "url"), grok_url));
    json_object_put(stored);
    json_object_put(m.config);
    pthread_mutex_destroy(&m.lock);
    char path[4096];
    m_path(&m, path, AI_STATE);
    assert(!unlink(path));
    m_path(&m, path, AI_CATALOG);
    assert(!unlink(path));
    m_path(&m, path, AI_CATALOG ".lock");
    assert(!unlink(path) && !rmdir(directory));
    return 0;
}
