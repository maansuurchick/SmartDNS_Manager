/* SPDX-License-Identifier: MIT */
#include "core.h"
#include "cache.h"
#include "transport.h"
#include "telemetry.h"
#include "manager.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <locale.h>

/* C11 DNS service. */
static _Atomic bool stopping, reloading;
static _Atomic int stop_signal;
static pthread_rwlock_t hosts_lock=PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t cache_lock=PTHREAD_MUTEX_INITIALIZER;
/* Guarded by cache_lock; allocated only after errors on an applied AI route. */
static struct ai_failures *ai_failures[DNS_AI_PROFILE_COUNT];
static pthread_mutex_t telemetry_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t health_lock=PTHREAD_MUTEX_INITIALIZER;
static void signal_handler(int signal) {
    if (signal == SIGHUP) reloading = 1;
    else {
        stop_signal=signal;
        stopping=1;
    }
}
struct group_health {
    char *url, *key;
    bool public_only,wait_on_timeout;
    struct upstream_health status;
    uint64_t instance, retry_after; /* UINT64_MAX while a recovery exchange owns the endpoint. */
};
struct configuration {
    struct configuration *shared;
    char listen[320], hosts[4096], cafile[4096];
    char bootstrap[16][320];
    const char *bootstrap_addresses[16];
    size_t bootstrap_count;
    struct upstream *upstreams, *fallbacks, gateway;
    struct upstream *route_server;
    struct group_health *group_servers; /* Owned by the root configuration. */
    size_t group_server_count;
    uint64_t group_revision, next_group_instance;
    size_t upstream_count, fallback_count;
    bool prefer_fast;
    struct pool_choice choices[2];
    /* Root only, protected by health_lock. */
    uint64_t retry_after;
    size_t recovery_cursor;
    bool recovery_inflight, previous_profile_failure;
    bool gateway_mode, gateway_local, gateway_fallback, has_gateway;
    struct dns_cache cache;
    size_t cache_size;
    struct telemetry *telemetry; /* Owned by the root configuration. */
    const char *last_path, *last_rule, *last_source, *last_group, *last_upstream;
    char rule_copy[DNS_MAX_NAME],source_copy[256],group_copy[256],exclusion_copy[DNS_MAX_NAME];
    uint64_t generation;
    uint32_t max_ttl;
    char ntp[32][DNS_MAX_NAME];
    size_t ntp_count;
    struct json_object *attempts;
    const char *last_origin;
    uint64_t request_deadline;
    char upstream_copy[2048];
};
static struct configuration *shared_config(struct configuration *c) { return c->shared ? c->shared : c; }
static void free_group_servers(struct group_health *list, size_t count) {
    for (size_t i=0;i<count;i++) {
        free(list[i].url);
        free(list[i].key);
    }
    free(list);
}
static void config_free(struct configuration *c) {
    if (c->attempts) json_object_put(c->attempts);
    if (c->telemetry) {
        telemetry_clear(c->telemetry);
        free(c->telemetry);
    }
    cache_free(&c->cache);
    for (size_t i=0; i<c->upstream_count; i++) upstream_free(&c->upstreams[i]);
    for (size_t i=0; i<c->fallback_count; i++) upstream_free(&c->fallbacks[i]);
    if (c->has_gateway) upstream_free(&c->gateway);
    free_group_servers(c->group_servers,c->group_server_count);
    free(c->upstreams); free(c->fallbacks);
}
static int copy_value(char *to, size_t capacity, const char *from) {
    if (!*from || strlen(from) >= capacity) return -1;
    strcpy(to, from); return 0;
}
static int config_read(const char *path, struct configuration *c) {
    memset(c, 0, sizeof(*c));
    strcpy(c->listen, "127.0.0.1:5354");
    c->gateway_local = true;
    c->cache_size = 4096;
    c->max_ttl=86400;
    const char *time_servers[]={"pool.ntp.org","time.cloudflare.com","time.google.com","time.windows.com",
        "time.nist.gov","ntp.keenetic.net","0.pool.ntp.org","1.pool.ntp.org","2.pool.ntp.org","3.pool.ntp.org",
        "0.openwrt.pool.ntp.org","1.openwrt.pool.ntp.org","2.openwrt.pool.ntp.org","3.openwrt.pool.ntp.org"};
    for (size_t i=0;i<sizeof(time_servers)/sizeof(time_servers[0]);i++) strcpy(c->ntp[c->ntp_count++],time_servers[i]);
    FILE *file=fopen(path, "r");
    if (!file) return -1;
    c->telemetry = malloc(sizeof(*c->telemetry));
    if (!c->telemetry) {
        fclose(file);
        return -1;
    }
    telemetry_init(c->telemetry);
    char *line=NULL; size_t capacity=0; int result=-1;
    while (getline(&line, &capacity, file)>=0) {
        if (strlen(line)>16384) goto done;
        char *state, *key=strtok_r(line, " \t\r\n", &state);
        if (!key || *key=='#') continue;
        char *value=strtok_r(NULL, " \t\r\n", &state);
        if (!value) goto done;
        if (!strcmp(key,"listen")) {
            if (copy_value(c->listen,sizeof(c->listen),value)) goto done;
        } else if (!strcmp(key,"hosts")) {
            if (*c->hosts) goto done;
            if (copy_value(c->hosts,sizeof(c->hosts),value)) goto done;
        } else if (!strcmp(key,"ca_file")) {
            if (copy_value(c->cafile,sizeof(c->cafile),value)) goto done;
        } else if (!strcmp(key,"bootstrap")) {
            char ip_text[256];
            const char *address=value;
            if (*address=='[') {
                const char *end=strchr(++address,']');
                if (!end || (size_t)(end-address)>=sizeof(ip_text)) goto done;
                memcpy(ip_text,address,(size_t)(end-address)); ip_text[end-address]=0;
            } else {
                const char *colon=strchr(address,':');
                size_t n=colon && !strchr(colon+1,':') ? (size_t)(colon-address) : strlen(address);
                if (n>=sizeof(ip_text)) goto done;
                memcpy(ip_text,address,n); ip_text[n]=0;
            }
            uint8_t numeric[16];
            if (inet_pton(AF_INET,ip_text,numeric)!=1 && inet_pton(AF_INET6,ip_text,numeric)!=1) goto done;
            if (c->bootstrap_count==16 ||
                copy_value(c->bootstrap[c->bootstrap_count],sizeof(c->bootstrap[0]),value)) goto done;
            c->bootstrap_addresses[c->bootstrap_count]=c->bootstrap[c->bootstrap_count];
            c->bootstrap_count++;
        } else if (!strcmp(key,"upstream") || !strcmp(key,"fallback")) {
            size_t *count=!strcmp(key,"upstream") ? &c->upstream_count : &c->fallback_count;
            struct upstream **servers=!strcmp(key,"upstream") ? &c->upstreams : &c->fallbacks;
            if (*count==64) goto done;
            void *grown=realloc(*servers,(*count+1)*sizeof(**servers));
            if (!grown) goto done;
            *servers=grown;
            if (upstream_init(&(*servers)[*count],value)) goto done;
            (*count)++;
        } else if (!strcmp(key,"server_selection")) {
            if (strcmp(value,"ordered") && strcmp(value,"fastest")) goto done;
            c->prefer_fast=!strcmp(value,"fastest");
        } else if (!strcmp(key,"gateway_endpoint")) {
            if (c->has_gateway || upstream_init(&c->gateway,value)) goto done;
            c->has_gateway=true;
        } else if (!strcmp(key,"dns_profile")) {
            if (strcmp(value,"normal") && strcmp(value,"gateway")) goto done;
            c->gateway_mode=!strcmp(value,"gateway");
        } else if (!strcmp(key,"gateway_local") || !strcmp(key,"gateway_fallback")) {
            bool enabled=!strcasecmp(value,"true") || !strcasecmp(value,"t") || !strcmp(value,"1");
            if (!enabled && strcasecmp(value,"false") && strcasecmp(value,"f") && strcmp(value,"0")) goto done;
            if (!strcmp(key,"gateway_local")) c->gateway_local=enabled;
            else c->gateway_fallback=enabled;
        } else if (!strcmp(key,"cache_size")) {
            char *end;
            unsigned long size = strtoul(value, &end, 10);
            if (*end || size > 1000000) goto done;
            c->cache_size = size;
        } else if (!strcmp(key,"min_ttl") || !strcmp(key,"max_ttl")) {
            char *end;
            unsigned long ttl=strtoul(value,&end,10);
            if (*end || ttl>1000000) goto done;
            if (!strcmp(key,"max_ttl")) c->max_ttl=(uint32_t)ttl;
        } else if (!strcmp(key,"ntp_bootstrap")) {
            if (!strcmp(value,"off")) c->ntp_count=0;
            else {
                uint8_t query[512];
                if (c->ntp_count==32 || !dns_make_question(query,value,1,0) || !strchr(value,'.')) goto done;
                strcpy(c->ntp[c->ntp_count++],value);
            }
        } else if (!strcmp(key,"log")) {
            /* Keep accepting existing log labels used by earlier releases. */
        } else goto done;
    }
    if (!c->upstream_count) {
        const char *defaults[]={"quic://dns.quad9.net","quic://p0.freedns.controld.com",
            "quic://dns.nextdns.io","quic://dns.comss.one","quic://dns.adguard-dns.com",
            "quic://dns.alidns.com:853","quic://doq.ffmuc.net"};
        c->upstreams=calloc(7,sizeof(*c->upstreams));
        if (!c->upstreams) goto done;
        for (size_t i=0;i<7;i++) {
            if (upstream_init(&c->upstreams[i],defaults[i])) goto done;
            c->upstream_count++;
        }
    }
    if (ferror(file) ||
        (c->gateway_mode && !c->has_gateway)) goto done;
    if (c->gateway_mode) {
        size_t n=strlen(c->gateway.host);
        const char *suffix=".cloudflare-gateway.com";
        size_t suffix_size=strlen(suffix);
        if (n<=suffix_size || strcmp(c->gateway.host+n-suffix_size,suffix) ||
            !strcmp(c->gateway.host,"dns.cloudflare-gateway.com") ||
            (c->gateway.protocol!=DNS_DOT && c->gateway.protocol!=DNS_DOH) ||
            (c->gateway.protocol==DNS_DOH && strcmp(c->gateway.path,"/dns-query"))) goto done;
    }
    if (!c->bootstrap_count) {
        const char *defaults[]={"1.1.1.1","8.8.8.8","[2606:4700:4700::1111]:53","[2001:4860:4860::8888]:53"};
        for (size_t i=0; i<4; i++) {
            strcpy(c->bootstrap[i],defaults[i]);
            c->bootstrap_addresses[i]=c->bootstrap[i];
        }
        c->bootstrap_count=4;
    }
    if (c->bootstrap_count==4 &&
        (!strcmp(c->bootstrap[0],"77.88.8.8") || !strcmp(c->bootstrap[0],"77.88.8.8:53")) &&
        !strcmp(c->bootstrap[1],"77.88.8.8:1253") &&
        (!strcmp(c->bootstrap[2],"8.8.8.8") || !strcmp(c->bootstrap[2],"8.8.8.8:53")) &&
        (!strcmp(c->bootstrap[3],"1.1.1.1") || !strcmp(c->bootstrap[3],"1.1.1.1:53"))) {
        strcpy(c->bootstrap[4],"[2606:4700:4700::1111]:53");
        strcpy(c->bootstrap[5],"[2001:4860:4860::8888]:53");
        c->bootstrap_addresses[4]=c->bootstrap[4]; c->bootstrap_addresses[5]=c->bootstrap[5];
        c->bootstrap_count=6;
    }
    result=cache_init(&c->cache,c->cache_size);
    for (size_t i=1;i<c->fallback_count;i++) c->fallbacks[i].short_idle=true;
    char settings[4096];
    if (strlen(c->hosts)+13<sizeof(settings)) {
        strcpy(settings,c->hosts);
        char *slash=strrchr(settings,'/');
        if (slash) {
            strcpy(slash+1,"config.json");
            struct json_object *saved=json_object_from_file(settings);
            struct json_object *enabled=NULL;
            if (saved && json_object_object_get_ex(saved,"query_log_enabled",&enabled) &&
                json_object_is_type(enabled,json_type_boolean)) c->telemetry->logging=json_object_get_boolean(enabled);
            if (saved) json_object_put(saved);
        }
    }
done:
    free(line); fclose(file);
    if (result) config_free(c);
    return result;
}

static void server_key(const struct upstream *server, char key[2048]) {
    uint8_t address[16];
    char host[sizeof(server->host)];
    strcpy(host,server->host);
    if (inet_pton(AF_INET6,server->host,address)==1)
        inet_ntop(AF_INET6,address,host,sizeof(host));
    for (char *p=host;*p;p++) if (*p>='A' && *p<='Z') *p+=(char)('a'-'A');
    snprintf(key,2048,"%u:[%s]:%ld%s",(unsigned)server->protocol,host,
             strtol(server->port,NULL,10),server->path);
}
static struct group_health *find_group_server(struct group_health *list,size_t count,const char *key) {
    for (size_t i=0;i<count;i++) if (!strcmp(list[i].key,key)) return &list[i];
    return NULL;
}
static void load_ai_routes(const char *hosts_path, struct host_table *hosts) {
    if (!hosts->local_disabled || !(hosts->ai_profiles.legacy || hosts->ai_profiles.grok)) return;
    char path[4128];
    int n = snprintf(path, sizeof(path), "%s.dns-ai.json", hosts_path);
    if (n < 0 || (size_t)n >= sizeof(path)) return;
    size_t size;
    char *text = m_read(path, DNS_AI_STATE_LIMIT, &size);
    J *state = text && !memchr(text, 0, size) ? m_json_parse(text) : NULL;
    free(text);
    for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
        if (!dns_ai_profiles_have(hosts->ai_profiles, i)) continue;
        char key[12];
        snprintf(key, sizeof(key), "%u", i);
        const char *endpoint = m_str(m_get(state, key), "url");
        if (m_ai_route(endpoint, i)) hosts->ai_routes[i] = strdup(endpoint);
    }
    if (state) json_object_put(state);
}
/* Reconcile with the applied snapshot. Keep counters for endpoints that survive reload. */
static int update_group_servers(struct configuration *c,const struct host_table *hosts) {
    struct group_health *next=NULL;
    size_t count=0;
    if (hosts->local_disabled && !c->gateway_mode) {
        for (size_t i=0;i<hosts->meta_count && count<64;i++) {
            const struct host_meta *meta=&hosts->meta[i];
            const char *url = meta->kind == 'u' ? meta->value :
                              meta->kind == 'a' ? hosts->ai_routes[dns_ai_profile(meta->value)] : NULL;
            struct upstream parsed;
            if (!url || upstream_init(&parsed,url)) continue;
            char key[2048];
            server_key(&parsed,key);
            struct group_health *duplicate=find_group_server(next,count,key);
            if (duplicate) {
                duplicate->public_only |= meta->kind == 'a';
                continue;
            }
            if (!next && !(next=calloc(64,sizeof(*next)))) return -1;
            next[count].key=strdup(key);
            next[count].url=strdup(url);
            next[count].public_only=meta->kind == 'a';
            if (!next[count].key || !next[count].url) {
                free_group_servers(next,count+1);
                return -1;
            }
            count++;
        }
    }
    pthread_mutex_lock(&health_lock);
    bool changed=count!=c->group_server_count;
    for (size_t i=0;i<count;i++) {
        struct group_health *previous=find_group_server(c->group_servers,c->group_server_count,next[i].key);
        if (previous) {
            next[i].status=previous->status;
            next[i].instance=previous->instance;
            next[i].retry_after=previous->retry_after;
            next[i].wait_on_timeout=previous->wait_on_timeout;
        } else next[i].instance=++c->next_group_instance;
        if (!changed && (strcmp(c->group_servers[i].url,next[i].url) ||
                         c->group_servers[i].public_only != next[i].public_only)) changed=true;
    }
    free_group_servers(c->group_servers,c->group_server_count);
    c->group_servers=next;
    c->group_server_count=count;
    if (changed) c->group_revision++;
    pthread_mutex_unlock(&health_lock);
    return changed;
}

static void record_health(struct upstream_health *target,const struct upstream_health *sample) {
    target->checked=sample->checked;
    target->latency_ms=sample->latency_ms;
    target->checks++;
    target->failed=sample->failed;
    target->timed_out=sample->timed_out;
    target->certificate_error=sample->certificate_error;
    target->timeouts+=sample->timed_out;
    target->reused=sample->reused;
    target->connected=sample->connected;
    if (sample->connect_ms) target->connect_ms=sample->connect_ms;
    if (sample->failed) { target->failures++; target->last_failure=sample->last_failure; }
    else target->last_success=sample->last_success;
}
enum { GROUP_DEFERRED = -2, GROUP_CLIENT_TIMEOUT_MS = 4000 };

static const char *exchange_error(int result,const uint8_t *answer) {
    if (result==UPSTREAM_DNS_ERROR) return (dns_u16(answer+2)&15)==5 ? "REFUSED" : "SERVFAIL";
    return result ? "DNS exchange failed" : "";
}

/* Client requests and periodic checks compete for the same recovery slot.
 * The table can be replaced during I/O; never keep an entry pointer across it. */
static int group_server_exchange(struct configuration *c,struct upstream *server,uint64_t revision,
                                 uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                                 uint64_t *resume_at) {
    struct configuration *root=shared_config(c);
    char key[2048];
    server_key(server,key);
    pthread_mutex_lock(&health_lock);
    struct group_health *entry=find_group_server(root->group_servers,root->group_server_count,key);
    uint64_t now=dns_now_ms();
    if (now>=deadline || (revision && revision!=root->group_revision)) {
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    if (entry && entry->retry_after>now) {
        if (resume_at && entry->wait_on_timeout) {
            uint64_t ready=entry->retry_after==UINT64_MAX ? now+100 : entry->retry_after;
            *resume_at=ready<deadline ? ready : deadline;
        }
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    uint64_t instance=entry ? entry->instance : 0;
    bool recovery=entry && entry->retry_after;
    if (recovery) entry->retry_after=UINT64_MAX;
    pthread_mutex_unlock(&health_lock);

    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    int result=upstream_exchange(server,&boot,*c->cafile ? c->cafile : NULL,
                                 query,size,answer,length,deadline);
    pthread_mutex_lock(&health_lock);
    entry=find_group_server(root->group_servers,root->group_server_count,key);
    if (entry && entry->instance==instance) {
        bool previous_failure=entry->status.failed;
        bool repeated_timeout=entry->status.timed_out && server->health.timed_out;
        record_health(&entry->status,&server->health);
        if (recovery || !entry->retry_after) {
            if (!result || result==UPSTREAM_DNS_ERROR) {
                entry->retry_after=0;
                entry->wait_on_timeout=false;
            }
            else if (recovery) entry->retry_after=dns_now_ms()+2000;
            else if (previous_failure) {
                /* A timeout may already have consumed four seconds. Let one
                 * exchange test recovery now. Keep the pause for explicit failures. */
                entry->wait_on_timeout=repeated_timeout;
                entry->retry_after=dns_now_ms()+(repeated_timeout ? 0 : 2000);
            }
        }
    }
    pthread_mutex_unlock(&health_lock);
    return result;
}

/* The caller holds health_lock while updating samples and selecting a server. */
static void select_server(struct configuration *root,unsigned pool,size_t measured,uint64_t now) {
    if (!root->prefer_fast || pool>1) return;
    struct upstream *servers=pool ? root->fallbacks : root->upstreams;
    size_t count=pool ? root->fallback_count : root->upstream_count;
    upstream_select(&root->choices[pool],servers,count,measured,now);
}

static int group_exchange(struct configuration *c, struct upstream *servers, size_t count, size_t only,
                          uint8_t *query, size_t size, uint8_t *answer, size_t *length) {
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    uint64_t deadline=dns_now_ms()+4000;
    if (c->request_deadline && deadline>c->request_deadline) deadline=c->request_deadline;
    size_t order[64];
    struct configuration *shared=shared_config(c);
    struct upstream *health=servers==c->upstreams ? shared->upstreams :
                            servers==c->fallbacks ? shared->fallbacks : &shared->gateway;
    pthread_mutex_lock(&health_lock);
    for (size_t i=0;i<count;i++) servers[i].health.failed=health[i].health.failed;
    size_t preferred=0;
    if (shared->prefer_fast && servers!=&c->gateway)
        preferred=shared->choices[servers==c->fallbacks].index;
    pthread_mutex_unlock(&health_lock);
    for (size_t i=0;i<count;i++) order[i]=i;
    if (preferred<count && preferred) {
        memmove(order+1,order,preferred*sizeof(*order));
        order[0]=preferred;
    }
    for (size_t i=1;i<count;i++) {
        size_t k=i;
        while (k && (servers[order[k-1]].health.failed && !servers[order[k]].health.failed)) {
            size_t prior=order[k-1]; order[k-1]=order[k]; order[k]=prior; k--;
        }
    }
    if (only<count) {
        order[0]=only;
        count=1;
    }
    int result=-1;
    for (size_t position=0;position<count && dns_now_ms()<deadline;position++) {
        size_t i=order[position];
        uint64_t attempt_deadline=deadline;
        if (position+1<count && deadline>dns_now_ms()+2000) attempt_deadline=dns_now_ms()+2000;
        result=upstream_exchange(&servers[i],&boot,*c->cafile ? c->cafile : NULL,
                                     query,size,answer,length,attempt_deadline);
        struct json_object *attempt=json_object_new_object();
        json_string(attempt,"server",servers[i].url);
        json_string(attempt,"state",result ? "error" : "success");
        json_string(attempt,"error",exchange_error(result,answer));
        json_number(attempt,"milliseconds",servers[i].health.latency_ms);
        if (c->attempts) json_object_array_add(c->attempts,attempt);
        else json_object_put(attempt);
        struct upstream *status=servers==c->upstreams ? &shared->upstreams[i] :
                                servers==c->fallbacks ? &shared->fallbacks[i] : &shared->gateway;
        if (shared!=c) {
            pthread_mutex_lock(&health_lock);
            record_health(&status->health,&servers[i].health);
            if (servers!=&c->gateway && servers[i].health.failed)
                select_server(shared,servers==c->fallbacks,SIZE_MAX,dns_now_ms());
            pthread_mutex_unlock(&health_lock);
        }
        c->last_upstream=servers[i].url;
        /* Preserve the original rejection unless the client opted out of
         * validation or the resolver reported a temporary cause. */
        if (result==UPSTREAM_DNS_ERROR && (dns_u16(answer+2)&15)==2 &&
            !(dns_u16(query+2)&0x0010) && !dns_temporary_error(answer,*length))
            return 0;
        if (!result) break;
    }
    return result;
}

/* A failed exchange for one name isn't enough to pause a profile while it
 * still has untried or working endpoints. A valid negative DNS reply counts
 * as a working transport. Group routes, HOSTS and cache use separate paths. */
static int profile_exchange(struct configuration *c,uint8_t *query,size_t size,uint8_t *answer,size_t *length) {
    struct configuration *root=shared_config(c);
    bool ordinary=!c->gateway_mode || c->gateway_fallback;
    struct {
        struct upstream *local, *shared;
        size_t count;
        const char *path;
    } pools[]={
        {&c->gateway,&root->gateway,c->gateway_mode ? 1U : 0U,"gateway"},
        {c->upstreams,root->upstreams,ordinary ? c->upstream_count : 0,c->gateway_mode ? "gateway_fallback" : "upstream"},
        {c->fallbacks,root->fallbacks,ordinary ? c->fallback_count : 0,c->gateway_mode ? "gateway_fallback" : "fallback"}
    };
    size_t slot=0;
    pthread_mutex_lock(&health_lock);
    bool recovering=root->retry_after!=0;
    if (recovering) {
        if (root->recovery_inflight || dns_now_ms()<root->retry_after) {
            pthread_mutex_unlock(&health_lock);
            return -1;
        }
        root->recovery_inflight=true;
        slot=root->recovery_cursor;
        root->recovery_cursor=(slot+1)%(pools[0].count+pools[1].count+pools[2].count);
    }
    pthread_mutex_unlock(&health_lock);

    int result=-1;
    for (size_t i=0;i<3;i++) {
        if (recovering && slot>=pools[i].count) {
            slot-=pools[i].count;
            continue;
        }
        if (!pools[i].count) continue;
        c->last_path=pools[i].path;
        result=group_exchange(c,pools[i].local,pools[i].count,recovering ? slot : SIZE_MAX,query,size,answer,length);
        if (!result || recovering) break;
    }
    pthread_mutex_lock(&health_lock);
    if (recovering) root->recovery_inflight=false;
    if (!result || result==UPSTREAM_DNS_ERROR) {
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    } else if (recovering || !root->retry_after) {
        bool all_failed=true;
        for (size_t i=0;i<3;i++)
            for (size_t j=0;j<pools[i].count;j++)
                if (!pools[i].shared[j].health.failed) all_failed=false;
        /* A malformed response can be specific to the question, even with
         * only one configured endpoint. Allow the next query to confirm. */
        if (all_failed && root->previous_profile_failure) root->retry_after=dns_now_ms()+2000;
        root->previous_profile_failure=all_failed;
    }
    pthread_mutex_unlock(&health_lock);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
static int route_exchange(struct configuration *c, const char *endpoint, uint8_t *query,
                          size_t size, uint8_t *answer, size_t *length, bool public_only,
                          uint64_t deadline,uint64_t *resume_at) {
    struct upstream *server = c->route_server;
    if (!server || strcmp(server->url, endpoint) || server->public_only != public_only) {
        if (!server) {
            server = malloc(sizeof(*server));
            if (!server) return -1;
            c->route_server = server;
        } else {
            upstream_free(server);
        }
        if (upstream_init(server, endpoint)) {
            free(server);
            c->route_server = NULL;
            return -1;
        }
        server->short_idle = true;
        server->public_only = public_only;
    }
    c->last_upstream = server->url;
    int result = group_server_exchange(c,server,0,query,size,answer,length,deadline,resume_at);
    if (result==GROUP_DEFERRED) return result;
    if (c->attempts) {
        struct json_object *attempt = json_object_new_object();
        json_string(attempt, "server", server->url);
        json_string(attempt, "state", result ? "error" : "success");
        json_string(attempt, "error", exchange_error(result,answer));
        json_number(attempt, "milliseconds", server->health.latency_ms);
        json_object_array_add(c->attempts, attempt);
    }
    /* Return the assigned resolver's DNS reply to the client and AI monitor. */
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
static int resolve(struct configuration *c, struct host_table *hosts,
                   uint8_t *query, size_t size, uint8_t *answer, size_t capacity, size_t *length,
                   uint64_t group_deadline,uint64_t *resume_at) {
    const char *rule, *excluded;
    c->request_deadline=dns_now_ms()+8000;
    if (c->attempts) json_object_put(c->attempts);
    c->attempts=json_object_new_array();
    struct configuration *shared=shared_config(c);
    c->last_path=c->gateway_mode ? "gateway" : "upstream";
    c->last_rule=c->last_source=c->last_group=c->last_upstream="";
    c->last_origin="";
    c->exclusion_copy[0]=0;
    struct dns_question parsed;
    if (dns_question(query,size,&parsed) || dns_validate(query,size) || (dns_u16(query+2)&0xf800)) return -1;
    char endpoint[sizeof(c->upstream_copy)] = "";
    bool group_route = false;
    unsigned ai_profile = 0;
    pthread_rwlock_rdlock(&hosts_lock);
    const char *exclusion=hosts->local_disabled ? NULL : hosts_exclusion(hosts,parsed.name);
    if (exclusion) {
        snprintf(c->exclusion_copy,sizeof(c->exclusion_copy),"%s",exclusion);
        const char *group=hosts_metadata(hosts,exclusion,'g');
        snprintf(c->group_copy,sizeof(c->group_copy),"%s",group ? group : "");
        c->last_group=c->group_copy;
    }
    bool marker = dns_service_marker(parsed.name);
    if (!c->gateway_mode || c->gateway_local || marker) {
        int local=hosts_answer(hosts,query,size,answer,capacity,length,&rule,&excluded);
        if (local) {
            if (local<0) { pthread_rwlock_unlock(&hosts_lock); return -1; }
            c->last_path="hosts";
            snprintf(c->rule_copy,sizeof(c->rule_copy),"%s",rule);
            const char *source=hosts_metadata(hosts,rule,'o'),*group=hosts_metadata(hosts,rule,'g');
            snprintf(c->source_copy,sizeof(c->source_copy),"%s",source ? source : "");
            snprintf(c->group_copy,sizeof(c->group_copy),"%s",group ? group : "");
            c->last_rule=c->rule_copy; c->last_source=c->source_copy; c->last_group=c->group_copy;
            pthread_rwlock_unlock(&hosts_lock);
            return 0;
        }
    }
    if (parsed.type==1 || parsed.type==28) {
        for (size_t i=0;i<c->ntp_count;i++) {
            if (strcmp(parsed.name,c->ntp[i])) continue;
            pthread_rwlock_unlock(&hosts_lock);
            c->last_path="ntp";
            for (size_t server=0;server<c->bootstrap_count;server++) {
                if (!bootstrap_exchange(c->bootstrap_addresses[server],query,size,answer,length)) {
                    c->last_upstream=c->bootstrap_addresses[server]; return 0;
                }
            }
            return -1;
        }
    }
    if (hosts->local_disabled && !c->gateway_mode && !marker) {
        const char *group = NULL;
        const char *url = hosts_route(hosts, parsed.name, &group);
        if (url) {
            group_route = true;
            const char *profile = hosts_metadata(hosts, group, 'a');
            if (profile) ai_profile = dns_ai_profile(profile);
            snprintf(endpoint, sizeof(endpoint), "%s", url);
            snprintf(c->group_copy, sizeof(c->group_copy), "%s", group);
            c->last_group = c->group_copy;
        }
    }
    pthread_mutex_lock(&cache_lock);
    uint64_t generation=shared->generation;
    int cached=cache_get(&shared->cache,query,size,answer,length,time(NULL));
    if (cached) {
        const char *upstream;
        cache_get_trace(&shared->cache,query,size,&c->last_origin,&upstream);
        snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",upstream);
        c->last_upstream=c->upstream_copy;
    }
    pthread_mutex_unlock(&cache_lock);
    pthread_rwlock_unlock(&hosts_lock);
    if (cached) { c->last_path="cache"; return 0; }
    int result;
    if (group_route) {
        c->last_path = "group";
        if (!*endpoint) return -1;
        result = route_exchange(c, endpoint, query, size, answer, length, ai_profile != 0,
                                group_deadline,resume_at);
        if (resume_at && result!=GROUP_DEFERRED && ai_profile && ai_profile < DNS_AI_PROFILE_COUNT) {
            pthread_mutex_lock(&cache_lock);
            if (shared->generation == generation)
                ai_note_reply(&ai_failures[ai_profile], &parsed,
                              result ? -1 : dns_u16(answer + 2) & 15, dns_now_ms());
            pthread_mutex_unlock(&cache_lock);
        }
        goto done;
    }
    result=profile_exchange(c,query,size,answer,length);
done:
    if (!result) {
        pthread_mutex_lock(&cache_lock);
        if (shared->generation==generation &&
            cache_store(&shared->cache,query,size,answer,*length,time(NULL),c->max_ttl)>0)
            cache_set_trace(&shared->cache,query,size,c->last_path,c->last_upstream);
        pthread_mutex_unlock(&cache_lock);
    }
    return result;
}
static void decorate_event(struct json_object *event,struct configuration *c) {
    if (!event) return;
    json_string(event,"profile",c->gateway_mode ? "gateway" : "normal");
    json_string(event,"origin",c->last_origin);
    json_string(event,"exclusion",c->exclusion_copy);
    json_object_object_add(event,"gateway_local",json_object_new_boolean(c->gateway_local));
    struct json_object *attempts=NULL;
    if (c->attempts && !json_object_deep_copy(c->attempts,&attempts,NULL))
        json_object_object_add(event,"attempts",attempts);
    if (!strcmp(c->last_path,"cache"))
        json_object_object_add(event,"cached",json_object_new_boolean(true));
}

static int listen_address(const char *text, int type) {
    char host[256], port[6];
    const char *start=text, *colon;
    if (*start=='[') {
        start++; colon=strchr(start,']');
        if (!colon || colon[1]!=':') return -1;
        if (copy_value(port,sizeof(port),colon+2)) return -1;
    } else {
        colon=strrchr(start,':');
        if (!colon || copy_value(port,sizeof(port),colon+1)) return -1;
    }
    size_t size=(size_t)(colon-start);
    if (size>=sizeof(host)) return -1;
    memcpy(host,start,size); host[size]=0;
    struct addrinfo hints={0}, *addr=NULL;
    hints.ai_socktype=type; hints.ai_flags=AI_NUMERICHOST|AI_NUMERICSERV|AI_PASSIVE;
    if (getaddrinfo(*host ? host : NULL,port,&hints,&addr)) return -1;
    int fd=socket(addr->ai_family,type,0);
    if (fd>=0) {
        int enabled=1;
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
        if (bind(fd,addr->ai_addr,addr->ai_addrlen) ||
            (type==SOCK_STREAM && listen(fd,16))) { close(fd); fd=-1; }
    }
    freeaddrinfo(addr); return fd;
}
static int socket_io(int fd,uint8_t *data,size_t length,bool write) {
    while (length) {
        ssize_t n=write ? send(fd,data,length,MSG_NOSIGNAL) : recv(fd,data,length,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        data+=n; length-=(size_t)n;
    }
    return 0;
}

static int control_listen(const char *config, char path[108]) {
    if (strlen(config)+5>=108) return -1;
    snprintf(path,108,"%s.sock",config);
    struct sockaddr_un addr={0};
    addr.sun_family=AF_UNIX;
    strcpy(addr.sun_path,path);
    struct stat info;
    if (!lstat(path,&info)) {
        if (!S_ISSOCK(info.st_mode)) return -1;
        int probe=socket(AF_UNIX,SOCK_STREAM,0);
        if (probe<0) return -1;
        int active=connect(probe,(struct sockaddr *)&addr,sizeof(addr));
        int error=errno; close(probe);
        if (!active || (error!=ECONNREFUSED && error!=ENOENT)) return -1;
        if (unlink(path)) return -1;
    }
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if (fd<0) return -1;
    if (bind(fd,(struct sockaddr *)&addr,sizeof(addr)) ||
        chmod(path,0600) || listen(fd,8)) {
        close(fd); return -1;
    }
    return fd;
}
static size_t query_parameter(const char *url,const char *name,char *out,size_t capacity) {
    const char *start=strchr(url,'?');
    out[0]=0;
    if (!start) return 0;
    size_t n=strlen(name);
    while (*start) {
        start++;
        if (!strncmp(start,name,n) && start[n]=='=') {
            start+=n+1;
            size_t used=0;
            while (*start && *start!='&' && used+1<capacity) {
                unsigned c=(unsigned char)*start++;
                if (c=='%' && start[0] && start[1]) {
                    char hex[3]={start[0],start[1],0},*end;
                    unsigned long decoded=strtoul(hex,&end,16);
                    if (*end || decoded==0) break;
                    c=(unsigned)decoded; start+=2;
                } else if (c=='+') c=' ';
                out[used++]=(char)c;
            }
            out[used]=0; return used;
        }
        start=strchr(start,'&');
        if (!start) break;
    }
    return 0;
}
struct json_object *process_resources(void) {
    struct json_object *result=json_object_new_object();
    FILE *file=fopen("/proc/self/status","r");
    uint64_t rss=0,anonymous=0,file_backed=0;
    if (file) {
        char line[256]; unsigned long long value;
        while (fgets(line,sizeof(line),file)) {
            if (sscanf(line,"VmRSS: %llu",&value)==1) rss=(uint64_t)value;
            else if (sscanf(line,"RssAnon: %llu",&value)==1) anonymous=(uint64_t)value;
            else if (sscanf(line,"RssFile: %llu",&value)==1) file_backed=(uint64_t)value;
        }
        fclose(file);
    }
    json_object_object_add(result,"available",json_object_new_boolean(rss>0));
    json_number(result,"rss_kib",rss); json_number(result,"anonymous_kib",anonymous);
    json_number(result,"file_kib",file_backed);
    static uint64_t last_at,last_cpu;
    static double percent;
    static bool sampled;
    struct timespec cpu;
    uint64_t now=dns_now_ms();
    if (!clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&cpu)) {
        uint64_t ns=(uint64_t)cpu.tv_sec*1000000000+(uint64_t)cpu.tv_nsec;
        if (last_at && now-last_at>=1000) {
            long cores=sysconf(_SC_NPROCESSORS_ONLN);
            percent=(double)(ns-last_cpu)/((now-last_at)*10000.0*(cores>0 ? cores : 1));
            if (percent>100) percent=100;
            sampled=true; last_at=now; last_cpu=ns;
        } else if (!last_at) { last_at=now; last_cpu=ns; }
    }
    json_object_object_add(result,"cpu_percent",sampled ? json_object_new_double(percent) : NULL);
    return result;
}
static void append_server_health(struct json_object *servers,const char *url,const char *pool,
                                 const struct upstream_health *health) {
    struct json_object *server=json_object_new_object();
    json_string(server,"server",url);
    json_string(server,"pool",pool);
    json_string(server,"state",!health->checks ? "unknown" : health->failed ? "down" : "up");
    json_number(server,"checks",health->checks);
    json_number(server,"failures",health->failures);
    json_number(server,"successes",health->checks-health->failures);
    json_number(server,"timeouts",health->timeouts);
    json_number(server,"connect_ms",health->connect_ms);
    json_object_object_add(server,"connected",json_object_new_boolean(health->connected &&
        time(NULL)-health->checked<90));
    json_object_object_add(server,"reused",json_object_new_boolean(health->reused));
    json_object_object_add(server,"tls_verified",json_object_new_boolean(health->last_success!=0 && !health->certificate_error));
    const char *protocol=!strncmp(url,"h3://",5) ? "doh3" : !strncmp(url,"https://",8) ? "doh" :
                         !strncmp(url,"quic://",7) ? "doq" : "dot";
    json_string(server,"transport",protocol);
    json_number(server,"latency_ms",health->latency_ms);
    json_timestamp(server,"checked",health->checked);
    json_timestamp(server,"last_success",health->last_success);
    json_timestamp(server,"last_failure",health->last_failure);
    json_string(server,"last_error",health->certificate_error ? "Ошибка сертификата TLS" :
                health->timed_out ? "Тайм-аут DNS" : health->failed ? "Ошибка обмена DNS" : "");
    json_object_array_add(servers,server);
}
static void handle_control(int listener,struct configuration *c,struct configuration *inspector,struct host_table *hosts) {
    int fd=accept(listener,NULL,NULL);
    if (fd<0) return;
    struct timeval timeout={1,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    char request[12288]; size_t size=0; char *body=NULL;
    while (size+1<sizeof(request)) {
        ssize_t n=recv(fd,request+size,sizeof(request)-size-1,0);
        if (n<=0) break;
        size+=(size_t)n; request[size]=0;
        body=strstr(request,"\r\n\r\n");
        if (body) break;
    }
    if (!body) { close(fd); return; }
    *body=0; body+=4;
    size_t content_length=0;
    char *length_header=strstr(request,"\r\nContent-Length:");
    if (!length_header) length_header=strstr(request,"\r\ncontent-length:");
    if (length_header) {
        char *end;
        unsigned long parsed=strtoul(strchr(length_header,':')+1,&end,10);
        if (parsed>2048 || (*end && *end!='\r')) { close(fd); return; }
        content_length=(size_t)parsed;
    }
    size_t offset=(size_t)(body-request);
    if (offset+content_length>=sizeof(request) ||
        (size<offset+content_length && socket_io(fd,(uint8_t *)request+size,
                                               offset+content_length-size,false))) {
        close(fd); return;
    }
    body[content_length]=0;
    char method[8],target[2048];
    if (sscanf(request,"%7s %2047s",method,target)!=2) { close(fd); return; }
    struct json_object *result=NULL;
    int status=200;
    if (!strcmp(method,"GET") && (!strncmp(target,"/runtime?",9) || !strcmp(target,"/runtime") ||
                                 !strncmp(target,"/snapshot?",10) || !strcmp(target,"/snapshot"))) {
        char limit[16],offset_text[16],search[256],path[64],summary[8];
        query_parameter(target,"limit",limit,sizeof(limit));
        query_parameter(target,"offset",offset_text,sizeof(offset_text));
        query_parameter(target,"q",search,sizeof(search));
        query_parameter(target,"path",path,sizeof(path));
        query_parameter(target,"summary",summary,sizeof(summary));
        int count=*limit ? atoi(limit) : 50;
        if (count<=0 || count>100) count=50;
        if (!strcmp(summary,"1")) count=0;
        int skip=atoi(offset_text); if (skip<0) skip=0;
        pthread_mutex_lock(&telemetry_lock);
        result=telemetry_snapshot(c->telemetry,count,skip,search,path);
        pthread_mutex_unlock(&telemetry_lock);
        json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
        json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
        json_object_object_add(result,"gateway_fallback",json_object_new_boolean(c->gateway_fallback));
        json_timestamp(result,"now",time(NULL));
        struct json_object *resources=process_resources();
        json_number(result,"rss_kib",json_object_get_int64(json_object_object_get(resources,"rss_kib")));
        json_object_object_add(result,"dns_resources",resources);
        pthread_mutex_lock(&cache_lock);
        json_number(result,"cache_entries",c->cache.used);
        pthread_mutex_unlock(&cache_lock);
        struct json_object *servers=json_object_new_array();
        json_object_object_add(result,"upstreams",servers);
        pthread_mutex_lock(&health_lock);
        for (unsigned pool=0;pool<3;pool++) {
            if (pool<2 && c->gateway_mode && !c->gateway_fallback) continue;
            struct upstream *list=pool==2 ? &c->gateway : pool ? c->fallbacks : c->upstreams;
            size_t count=pool==2 ? (c->gateway_mode ? 1 : 0) : pool ? c->fallback_count : c->upstream_count;
            for (size_t i=0;i<count;i++) {
                append_server_health(servers,list[i].url,pool==1 ? "reserve" : "primary",&list[i].health);
                if (pool<2 && c->prefer_fast && i==c->choices[pool].index && !list[i].health.failed) {
                    struct json_object *row=json_object_array_get_idx(servers,json_object_array_length(servers)-1);
                    json_string(row,"preferred_reason",c->choices[pool].reason ? c->choices[pool].reason : "order");
                }
            }
        }
        for (size_t i=0;i<c->group_server_count;i++)
            append_server_health(servers,c->group_servers[i].url,"group",&c->group_servers[i].status);
        pthread_mutex_unlock(&health_lock);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ai-profiles")) {
        result=json_object_new_object();
        pthread_rwlock_rdlock(&hosts_lock);
        struct dns_ai_profiles profiles = {0};
        if (hosts->local_disabled && !c->gateway_mode) profiles = hosts->ai_profiles;
        json_number(result,"profiles",profiles.legacy);
        json_number(result,"profiles_grok",profiles.grok);
        struct json_object *errors = json_object_new_object();
        pthread_mutex_lock(&cache_lock);
        uint64_t now = dns_now_ms();
        for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
            if (!dns_ai_profiles_have(profiles, i) || !hosts->ai_routes[i]) continue;
            char key[12];
            snprintf(key, sizeof(key), "%u", i);
            json_string(result,key,hosts->ai_routes[i]);
            const struct ai_failures *f = ai_failures[i];
            if (!f) continue;
            if (now - f->times[2] > 60000) {
                free(ai_failures[i]);
                ai_failures[i] = NULL;
            } else if (ai_recent_failures(f, now)) {
                struct json_object *sample = json_object_new_object();
                json_string(sample, "name", f->name);
                json_number(sample, "type", f->type);
                json_number(sample, "at_ms", f->times[2]);
                json_object_object_add(errors, key, sample);
            }
        }
        pthread_mutex_unlock(&cache_lock);
        json_object_object_add(result, "errors", errors);
        pthread_rwlock_unlock(&hosts_lock);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ping")) {
        result=json_object_new_object();
        json_object_object_add(result,"running",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/reload")) {
        atomic_store(&reloading,true);
        result=json_object_new_object();
        json_object_object_add(result,"requested",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/explain")) {
        struct json_object *payload=json_tokener_parse(body);
        struct json_object *domain=NULL,*type=NULL;
        if (!payload || !json_object_is_type(payload,json_type_object) ||
            !json_object_object_get_ex(payload,"domain",&domain) ||
            !json_object_is_type(domain,json_type_string) ||
            !json_object_object_get_ex(payload,"type",&type) ||
            !json_object_is_type(type,json_type_string)) status=400;
        uint8_t query[512];
        uint8_t *answer=NULL;
        size_t query_size=0,answer_size=0;
        if (status==200) {
            const char *name=json_object_get_string(domain),*record=json_object_get_string(type);
            unsigned code=!strcmp(record,"A") ? 1 : !strcmp(record,"AAAA") ? 28 :
                          !strcmp(record,"HTTPS") ? 65 : !strcmp(record,"SVCB") ? 64 : 0;
            if (code && strchr(name,'.'))
                query_size=dns_make_question(query,name,(uint16_t)code,0);
            if (!query_size) status=400;
            else answer=malloc(DNS_MAX_PACKET);
            if (!answer && status==200) status=500;
        }
        if (status==200) {
            struct timespec start,end;
            clock_gettime(CLOCK_MONOTONIC,&start);
            if (resolve(inspector,hosts,query,query_size,answer,DNS_MAX_PACKET,&answer_size,
                        dns_now_ms()+GROUP_CLIENT_TIMEOUT_MS,NULL)) {
                memcpy(answer,query,query_size);
                dns_put16(answer+2,0x8182); answer_size=query_size;
            }
            clock_gettime(CLOCK_MONOTONIC,&end);
            double elapsed=(end.tv_sec-start.tv_sec)*1000.0+(end.tv_nsec-start.tv_nsec)/1000000.0;
            result=telemetry_event(query,query_size,answer,answer_size,inspector->last_path,inspector->last_rule,
                inspector->last_source,inspector->last_group,inspector->last_upstream,"",true,elapsed);
            decorate_event(result,inspector);
            pthread_mutex_lock(&telemetry_lock);
            telemetry_record(c->telemetry,result);
            if (result) {
                struct json_object *copy=NULL;
                if (!json_object_deep_copy(result,&copy,NULL)) {
                    json_object_put(result); result=copy;
                } else { json_object_put(result); result=NULL; }
            }
            pthread_mutex_unlock(&telemetry_lock);
            if (result) {
                json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
                json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
            }
        }
        if (payload) json_object_put(payload);
        free(answer);
        if (!result) { result=json_object_new_object(); json_string(result,"error","invalid diagnostic request"); }
    } else if (!strcmp(method,"POST") && !strcmp(target,"/cache")) {
        pthread_mutex_lock(&cache_lock);
        cache_clear(&c->cache); c->generation++;
        pthread_mutex_unlock(&cache_lock);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/journal")) {
        struct json_object *payload=json_tokener_parse(body);
        pthread_mutex_lock(&telemetry_lock);
        if (!payload || !json_object_is_type(payload,json_type_object)) status=400;
        else {
            struct json_object *enabled=NULL;
            if (json_object_object_get_ex(payload,"enabled",&enabled)) {
                if (!json_object_is_type(enabled,json_type_boolean)) status=400;
                else c->telemetry->logging=json_object_get_boolean(enabled);
            }
            if (status==200 && json_object_get_boolean(json_object_object_get(payload,"clear")))
                telemetry_clear(c->telemetry);
        }
        pthread_mutex_unlock(&telemetry_lock);
        if (payload) json_object_put(payload);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(status==200));
    } else { status=404; result=json_object_new_object(); json_string(result,"error","unsupported endpoint"); }
    if (!result) { close(fd); return; }
    const char *text=json_object_to_json_string_ext(result,JSON_C_TO_STRING_PLAIN);
    char header[256];
    int n=snprintf(header,sizeof(header),"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
        status,status==200 ? "OK" : "Error",strlen(text));
    if (n>0 && n<(int)sizeof(header) && !socket_io(fd,(uint8_t *)header,(size_t)n,true))
        socket_io(fd,(uint8_t *)text,strlen(text),true);
    json_object_put(result); close(fd);
}

struct dns_job {
    int fd;
    bool tcp,probe;
    unsigned pool,tcp_queries;
    size_t index,size;
    uint64_t group_revision,tcp_deadline,started,resume_at;
    uint8_t *query;
    struct sockaddr_storage peer;
    socklen_t peer_size;
};
struct control_context {
    int listener;
    struct configuration *config,*inspector;
    struct host_table *hosts;
};
static void maintain_connections(struct configuration *config);
static void *control_run(void *opaque) {
    struct control_context *context=opaque;
    while (!stopping) {
        maintain_connections(context->inspector);
        struct pollfd ready={context->listener,POLLIN,0};
        if (poll(&ready,1,100)>0 && (ready.revents&POLLIN))
            handle_control(context->listener,context->config,context->inspector,context->hosts);
    }
    return NULL;
}
static void answer_udp(int fd,const struct sockaddr_storage *peer,socklen_t peer_size,
                       const uint8_t *query,size_t query_size,uint8_t *answer,size_t size) {
    if (!query || query_size<12) return;
    if (size>dns_udp_limit(query,query_size)) {
        struct dns_question question;
        if (!dns_question(query,query_size,&question)) {
            uint16_t flags=dns_u16(answer+2)|0x0200;
            memcpy(answer,query,question.end); size=question.end;
            dns_put16(answer+2,flags); memset(answer+6,0,6);
        }
    }
    sendto(fd,answer,size,0,(const struct sockaddr *)peer,peer_size);
}
static bool fast_udp(struct configuration *config,struct host_table *hosts,int fd,
                      const struct sockaddr_storage *peer,socklen_t peer_size,
                      const uint8_t *query,size_t size,uint8_t *answer) {
    struct dns_question q;
    if (dns_question(query,size,&q) || dns_validate(query,size) || (dns_u16(query+2)&0xf800)) return false;
    const char *rule=NULL,*exclusion=NULL;
    size_t length=0;
    struct json_object *event=NULL;
    char peer_text[64]="";
    getnameinfo((const struct sockaddr *)peer,peer_size,peer_text,sizeof(peer_text),NULL,0,NI_NUMERICHOST);
    bool marker=dns_service_marker(q.name);
    pthread_rwlock_rdlock(&hosts_lock);
    int local=0;
    if (!config->gateway_mode || config->gateway_local || marker)
        local=hosts_answer(hosts,query,size,answer,DNS_MAX_PACKET,&length,&rule,&exclusion);
    if (local==1) {
        event=telemetry_event(query,size,answer,length,"hosts",rule,hosts_metadata(hosts,rule,'o'),
                              hosts_metadata(hosts,rule,'g'),"",peer_text,false,0);
    }
    if (local!=1) {
        pthread_mutex_lock(&cache_lock);
        int cached=cache_get(&config->cache,query,size,answer,&length,time(NULL));
        if (cached) {
            const char *origin,*upstream;
            cache_get_trace(&config->cache,query,size,&origin,&upstream);
            const char *group = NULL;
            if (!strcmp(origin, "group"))
                hosts_route(hosts, q.name, &group);
            event=telemetry_event(query,size,answer,length,"cache","","",group,upstream,peer_text,false,0);
            if (event) json_string(event,"origin",origin);
        }
        pthread_mutex_unlock(&cache_lock);
        if (!cached) {
            pthread_rwlock_unlock(&hosts_lock);
            return false;
        }
    }
    pthread_rwlock_unlock(&hosts_lock);
    if (event) {
        json_string(event,"profile",config->gateway_mode ? "gateway" : "normal");
        json_object_object_add(event,"gateway_local",json_object_new_boolean(config->gateway_local));
    }
    pthread_mutex_lock(&telemetry_lock);
    telemetry_record(config->telemetry,event);
    if (event) json_object_put(event);
    pthread_mutex_unlock(&telemetry_lock);
    dns_put16(answer+2,dns_u16(answer+2)|0x0080);
    answer_udp(fd,peer,peer_size,query,size,answer,length);
    return true;
}
struct worker_pool {
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    struct dns_job jobs[128];
    size_t start,count,waiting_count,waiting_bytes;
    bool shutdown;
    struct configuration *root;
    struct host_table *hosts;
};
struct dns_worker {
    struct worker_pool *pool;
    struct configuration *config;
    unsigned number;
    pthread_t thread;
};
static struct configuration *clone_config(struct configuration *root) {
    struct configuration *copy=malloc(sizeof(*copy));
    if (!copy) return NULL;
    memcpy(copy,root,sizeof(*copy)); copy->shared=root; copy->attempts=NULL;
    copy->route_server = NULL;
    copy->group_servers=NULL; copy->group_server_count=0;
    copy->upstreams=malloc(root->upstream_count*sizeof(*copy->upstreams));
    copy->fallbacks=root->fallback_count ? malloc(root->fallback_count*sizeof(*copy->fallbacks)) : NULL;
    if (!copy->upstreams || (root->fallback_count && !copy->fallbacks)) {
        free(copy->upstreams); free(copy->fallbacks); free(copy); return NULL;
    }
    memcpy(copy->upstreams,root->upstreams,root->upstream_count*sizeof(*copy->upstreams));
    if (root->fallback_count) memcpy(copy->fallbacks,root->fallbacks,root->fallback_count*sizeof(*copy->fallbacks));
    for (size_t i=0;i<copy->bootstrap_count;i++) copy->bootstrap_addresses[i]=copy->bootstrap[i];
    /* Each worker owns its sessions. The HOSTS, cache and journal are shared. */
    for (unsigned pool=0;pool<3;pool++) {
        struct upstream *list=pool==0 ? copy->upstreams : pool==1 ? copy->fallbacks : &copy->gateway;
        size_t count=pool==0 ? copy->upstream_count : pool==1 ? copy->fallback_count : copy->has_gateway;
        if (!list) continue;
        for (size_t i=0;i<count;i++) {
            list[i].tls=NULL; list[i].quic=NULL; list[i].fd=-1;
        }
    }
    return copy;
}
static void free_clone(struct configuration *copy) {
    if (!copy) return;
    if (copy->attempts) json_object_put(copy->attempts);
    for (size_t i=0;i<copy->upstream_count;i++) upstream_free(&copy->upstreams[i]);
    for (size_t i=0;i<copy->fallback_count;i++) upstream_free(&copy->fallbacks[i]);
    if (copy->has_gateway) upstream_free(&copy->gateway);
    if (copy->route_server) {
        upstream_free(copy->route_server);
        free(copy->route_server);
    }
    free(copy->upstreams); free(copy->fallbacks);
    free(copy);
}
static void maintain_connections(struct configuration *config) {
    uint64_t now=dns_now_ms();
    if (config->route_server) {
        struct upstream *server = config->route_server;
        if (server->last_used && now - server->last_used > 12000) {
            upstream_free(server);
            free(server);
            config->route_server = NULL;
        } else if (server->quic) {
            quic_maintain(server);
        }
    }
    for (unsigned pool=0;pool<3;pool++) {
        struct upstream *list=pool==0 ? config->upstreams : pool==1 ? config->fallbacks : &config->gateway;
        size_t count=pool==0 ? config->upstream_count : pool==1 ? config->fallback_count : config->has_gateway;
        for (size_t i=0;i<count;i++) {
            if (list[i].last_used && now-list[i].last_used>(list[i].short_idle ? 12000U : 90000U))
                upstream_disconnect(&list[i]);
            else if (list[i].quic) quic_maintain(&list[i]);
        }
    }
}
static bool enqueue(struct worker_pool *pool,struct dns_job job) {
    pthread_mutex_lock(&pool->mutex);
    bool accepted=pool->count<128 && !pool->shutdown;
    /* Leave room for unrelated requests and bound the retained TCP payloads. */
    if (accepted && job.resume_at) {
        accepted=pool->waiting_count<64 && job.size<=65536-pool->waiting_bytes;
        if (accepted) {
            pool->waiting_count++;
            pool->waiting_bytes+=job.size;
        }
    }
    if (accepted) {
        pool->jobs[(pool->start+pool->count)%128]=job; pool->count++;
        pthread_cond_broadcast(&pool->ready);
    }
    pthread_mutex_unlock(&pool->mutex);
    return accepted;
}
static void publish_probe(struct configuration *c,struct upstream *server,unsigned pool,size_t index) {
    struct configuration *root=shared_config(c);
    struct upstream *target=pool==0 ? &root->upstreams[index] : pool==1 ? &root->fallbacks[index] : &root->gateway;
    pthread_mutex_lock(&health_lock);
    record_health(&target->health,&server->health);
    if (!server->health.failed) {
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    }
    if (root->prefer_fast && pool<2) {
        select_server(root,pool,index,dns_now_ms());
    }
    pthread_mutex_unlock(&health_lock);
}
static void *worker_run(void *opaque) {
    struct dns_worker *worker=opaque;
    struct worker_pool *pool=worker->pool;
    struct configuration *config=worker->config,*root=pool->root;
    uint8_t *answer=malloc(DNS_MAX_PACKET);
    if (!answer) return NULL;
    for (;;) {
        pthread_mutex_lock(&pool->mutex);
        size_t selected=0;
        for (;;) {
            uint64_t now=dns_now_ms(),wait=250;
            for (selected=0;selected<pool->count;selected++) {
                struct dns_job *candidate=&pool->jobs[(pool->start+selected)%128];
                if (candidate->resume_at>now) {
                    uint64_t delay=candidate->resume_at-now;
                    if (delay<wait) wait=delay;
                    continue;
                }
                if (!candidate->probe || (candidate->pool*64+candidate->index)%4==worker->number) break;
            }
            if (selected<pool->count || pool->shutdown) break;
            struct timespec wake;
            clock_gettime(CLOCK_REALTIME,&wake);
            wake.tv_nsec+=(long)wait*1000000;
            if (wake.tv_nsec>=1000000000) { wake.tv_nsec-=1000000000; wake.tv_sec++; }
            int result=pthread_cond_timedwait(&pool->ready,&pool->mutex,&wake);
            if (result==ETIMEDOUT) {
                pthread_mutex_unlock(&pool->mutex);
                maintain_connections(config);
                pthread_mutex_lock(&pool->mutex);
            }
        }
        if (pool->shutdown && !pool->count) { pthread_mutex_unlock(&pool->mutex); break; }
        struct dns_job job=pool->jobs[(pool->start+selected)%128];
        if (job.resume_at) {
            pool->waiting_count--;
            pool->waiting_bytes-=job.size;
            job.resume_at=0;
        }
        for (size_t k=selected;k+1<pool->count;k++)
            pool->jobs[(pool->start+k)%128]=pool->jobs[(pool->start+k+1)%128];
        pool->count--;
        pthread_mutex_unlock(&pool->mutex);
        if (job.probe) {
            struct upstream group;
            struct upstream *server=job.pool==0 ? &config->upstreams[job.index] :
                                    job.pool==1 ? &config->fallbacks[job.index] : &config->gateway;
            if (job.group_revision) {
                pthread_mutex_lock(&health_lock);
                bool ready=root->group_revision==job.group_revision && job.index<root->group_server_count &&
                           !upstream_init(&group,root->group_servers[job.index].url);
                if (ready) group.public_only=root->group_servers[job.index].public_only;
                pthread_mutex_unlock(&health_lock);
                if (!ready) continue;
                server=&group;
            }
            uint8_t question[512]; size_t size=dns_make_question(question,"example.com",1,0),length=0;
            if (job.group_revision) {
                group_server_exchange(config,server,job.group_revision,question,size,answer,&length,dns_now_ms()+3000,NULL);
                upstream_free(server);
            } else {
                struct bootstrap_servers boot={config->bootstrap_addresses,config->bootstrap_count};
                upstream_exchange(server,&boot,*config->cafile ? config->cafile : NULL,
                                  question,size,answer,&length,dns_now_ms()+3000);
                publish_probe(config,server,job.pool,job.index);
            }
            continue;
        }
tcp_next:
        if (job.tcp && !job.query) {
            if (!job.tcp_queries) job.tcp_deadline=dns_now_ms()+8000;
            struct timeval timeout=job.tcp_queries ? (struct timeval){0,200000} : (struct timeval){2,0};
            setsockopt(job.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
            timeout=(struct timeval){2,0};
            setsockopt(job.fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
            uint8_t header[2];
            if (socket_io(job.fd,header,2,false) || (job.size=dns_u16(header))<12) {
                close(job.fd); continue;
            }
            job.query=malloc(job.size);
            if (!job.query || socket_io(job.fd,job.query,job.size,false)) {
                free(job.query); close(job.fd); continue;
            }
        }
        if (!job.query) continue;
        size_t response_size=0;
        if (!job.started) job.started=dns_now_ms();
        int result=resolve(config,pool->hosts,job.query,job.size,answer,DNS_MAX_PACKET,&response_size,
                           job.started+GROUP_CLIENT_TIMEOUT_MS,&job.resume_at);
        if (result==GROUP_DEFERRED && job.resume_at && enqueue(pool,job)) continue;
        if (result) {
            struct dns_question q;
            if (dns_question(job.query,job.size,&q)) {
                memset(answer,0,12); dns_put16(answer,dns_u16(job.query));
                dns_put16(answer+2,0x8081|(dns_u16(job.query+2)&0x0110));
                response_size=12;
            } else {
                memcpy(answer,job.query,q.end); response_size=q.end;
                unsigned code=dns_validate(job.query,job.size) || (dns_u16(job.query+2)&0xf800) ? 1 : 2;
                dns_put16(answer+2,0x8080|code|(dns_u16(job.query+2)&0x0110)); memset(answer+6,0,6);
            }
        }
        dns_put16(answer+2,dns_u16(answer+2)|0x0080);
        char peer[64]="";
        getnameinfo((struct sockaddr *)&job.peer,job.peer_size,peer,sizeof(peer),NULL,0,NI_NUMERICHOST);
        struct json_object *event=telemetry_event(job.query,job.size,answer,response_size,
            config->last_path,config->last_rule,config->last_source,config->last_group,
            config->last_upstream,peer,false,(double)(dns_now_ms()-job.started));
        decorate_event(event,config);
        pthread_mutex_lock(&telemetry_lock);
        telemetry_record(root->telemetry,event);
        if (event) json_object_put(event);
        pthread_mutex_unlock(&telemetry_lock);
        if (job.tcp) {
            uint8_t header[2]; dns_put16(header,(uint16_t)response_size);
            int failed=socket_io(job.fd,header,2,true)||socket_io(job.fd,answer,response_size,true);
            free(job.query);job.query=NULL;
            job.started=0; job.resume_at=0;
            if(!failed&&!stopping&&++job.tcp_queries<16&&dns_now_ms()<job.tcp_deadline)goto tcp_next;
            close(job.fd);
        } else answer_udp(job.fd,&job.peer,job.peer_size,job.query,job.size,answer,response_size);
        free(job.query);
    }
    free(answer); return NULL;
}

int core_validate_file(const char *path) {
    struct configuration *c=calloc(1,sizeof(*c));
    if(!c)return -1;
    if(config_read(path,c)){free(c);return -1;}
    struct host_table hosts={0};char error[256];
    int r=hosts_load(c->hosts,&hosts,error,sizeof(error));
    hosts_free(&hosts);config_free(c);free(c);return r;
}
int main(int argc,char **argv) {
    setlocale(LC_CTYPE,"C.UTF-8");
    if(argc>1 && !strcmp(argv[1],"check-config"))return argc==4&&!strcmp(argv[2],"-c")?core_validate_file(argv[3])!=0:2;
    if(argc>1 && !strcmp(argv[1],"dns")){argc--;argv++;}
    else if(argc>1 && argv[1][0]!='-')return manager_main(argc,argv);
    if (argc==2 && !strcmp(argv[1],"-version")) {
        puts("SmartDNS Manager " SMARTDNS_VERSION); return 0;
    }
    if (argc!=3 || strcmp(argv[1],"-c")) {
        fputs("usage: smartdns-core -c CONFIG\n",stderr); return 2;
    }
    struct configuration *config=calloc(1,sizeof(*config));
    struct host_table hosts={0};
    char error[256]={0};
    if (!config || config_read(argv[2],config)) {
        fputs("invalid DNS configuration\n",stderr); free(config); return 1;
    }
    if (transport_init(*config->cafile ? config->cafile : NULL)) {
        fputs("cannot load TLS trust store\n",stderr);
        config_free(config); free(config); transport_cleanup(); return 1;
    }
    if (hosts_load(config->hosts,&hosts,error,sizeof(error))) {
        fprintf(stderr,"HOSTS: %s\n",error);
        config_free(config); free(config); transport_cleanup(); return 1;
    }
    if (!config->gateway_mode) load_ai_routes(config->hosts,&hosts);
    if (update_group_servers(config,&hosts)<0) {
        fputs("cannot allocate group DNS status\n",stderr);
        hosts_free(&hosts); config_free(config); free(config); transport_cleanup(); return 1;
    }
    int udp=listen_address(config->listen,SOCK_DGRAM), tcp=listen_address(config->listen,SOCK_STREAM);
    char control_path[108];
    int control=control_listen(argv[2],control_path);
    uint8_t *query=malloc(DNS_MAX_PACKET), *answer=malloc(DNS_MAX_PACKET);
    if (udp<0 || tcp<0 || control<0 || !query || !answer) {
        fputs("cannot allocate DNS listener\n",stderr);
        if (udp>=0) close(udp);
        if (tcp>=0) close(tcp);
        if (control>=0) { close(control); unlink(control_path); }
        hosts_free(&hosts); config_free(config); free(config); free(query); free(answer);
        transport_cleanup(); return 1;
    }
    struct configuration *inspector=clone_config(config);
    struct worker_pool pool={0};
    pool.root=config; pool.hosts=&hosts;
    pthread_mutex_init(&pool.mutex,NULL); pthread_cond_init(&pool.ready,NULL);
    struct dns_worker workers[4]={0};
    pthread_attr_t attributes;
    pthread_attr_init(&attributes); pthread_attr_setstacksize(&attributes,256*1024);
    size_t started_workers=0;
    for (size_t i=0;i<4;i++) {
        workers[i].pool=&pool; workers[i].config=clone_config(config); workers[i].number=(unsigned)i;
        if (!workers[i].config || pthread_create(&workers[i].thread,&attributes,worker_run,&workers[i])) {
            free_clone(workers[i].config); break;
        }
        started_workers++;
    }
    pthread_attr_destroy(&attributes);
    if (!inspector || started_workers!=4) stopping=1;
    struct control_context control_context={control,config,inspector,&hosts};
    pthread_t control_thread;
    bool control_started=false;
    if (!stopping && !pthread_create(&control_thread,NULL,control_run,&control_context)) control_started=true;
    else stopping=1;
    struct sigaction signals={0};
    signals.sa_handler=signal_handler; sigemptyset(&signals.sa_mask);
    sigaction(SIGTERM,&signals,NULL); sigaction(SIGINT,&signals,NULL); sigaction(SIGHUP,&signals,NULL);
    signal(SIGPIPE,SIG_IGN);
    if (control_started)
        fprintf(stderr,"SmartDNS started: PID %ld, %s\n",(long)getpid(),config->listen);
    else
        fprintf(stderr,"SmartDNS startup failed: %zu of 4 DNS workers, no control thread\n",
                started_workers);
    uint64_t next_probe=dns_now_ms()+2000,round_end=next_probe+30000;
    uint64_t next_prune=dns_now_ms()+30000;
    unsigned probe_pool=0; size_t probe_index=0;
    while (!stopping) {
        if (dns_now_ms()>=next_prune) {
            pthread_mutex_lock(&cache_lock);
            cache_prune(&config->cache,time(NULL));
            pthread_mutex_unlock(&cache_lock);
            next_prune=dns_now_ms()+30000;
        }
        if (atomic_exchange(&reloading,false)) {
            struct host_table replacement={0};
            if (hosts_load(config->hosts,&replacement,error,sizeof(error))) fprintf(stderr,"reload rejected: %s\n",error);
            else {
                if (!config->gateway_mode) load_ai_routes(config->hosts,&replacement);
                int groups_changed=update_group_servers(config,&replacement);
                if (groups_changed<0) {
                    fputs("reload rejected: cannot allocate group DNS status\n",stderr);
                    hosts_free(&replacement);
                    continue;
                }
                pthread_rwlock_wrlock(&hosts_lock);
                struct host_table old=hosts; hosts=replacement;
                pthread_mutex_lock(&cache_lock);
                for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
                    if (ai_failures[i] && (!old.ai_routes[i] || !hosts.ai_routes[i] ||
                        strcmp(old.ai_routes[i], hosts.ai_routes[i]))) {
                        free(ai_failures[i]);
                        ai_failures[i] = NULL;
                    }
                }
                cache_clear(&config->cache); config->generation++;
                pthread_mutex_unlock(&cache_lock);
                pthread_rwlock_unlock(&hosts_lock);
                hosts_free(&old);
                if (groups_changed) {
                    probe_pool=0; probe_index=0;
                    next_probe=dns_now_ms(); round_end=next_probe+30000;
                }
            }
        }
        if (dns_now_ms()>=next_probe) {
            size_t counts[]={config->gateway_mode && !config->gateway_fallback ? 0 : config->upstream_count,
                             config->gateway_mode && !config->gateway_fallback ? 0 : config->fallback_count,
                             config->gateway_mode ? 1 : 0,config->group_server_count};
            while (probe_pool<4 && probe_index>=counts[probe_pool]) { probe_pool++; probe_index=0; }
            if (probe_pool<4) {
                struct dns_job job={0}; job.probe=true; job.pool=probe_pool; job.index=probe_index++;
                if (probe_pool==3) job.group_revision=config->group_revision;
                enqueue(&pool,job); next_probe=dns_now_ms()+200;
            } else {
                next_probe=round_end; round_end+=30000; probe_pool=0; probe_index=0;
                if (next_probe<dns_now_ms()) next_probe=dns_now_ms()+200;
            }
        }
        struct pollfd ready[2]={{udp,POLLIN,0},{tcp,POLLIN,0}};
        if (poll(ready,2,100)<=0) continue;
        for (unsigned i=0;i<2;i++) {
            if (!(ready[i].revents&POLLIN)) continue;
            struct dns_job job={0};
            job.peer_size=sizeof(job.peer); job.tcp=i==1;
            if (!job.tcp) {
                ssize_t n=recvfrom(udp,query,DNS_MAX_PACKET,0,(struct sockaddr *)&job.peer,&job.peer_size);
                if (n<12) continue;
                if (fast_udp(config,&hosts,udp,&job.peer,job.peer_size,query,(size_t)n,answer)) continue;
                job.size=(size_t)n; job.fd=udp; job.query=malloc(job.size);
                if (!job.query) continue;
                memcpy(job.query,query,job.size);
            } else {
                job.fd=accept(tcp,(struct sockaddr *)&job.peer,&job.peer_size);
                if (job.fd<0) continue;
            }
            if (!enqueue(&pool,job)) {
                free(job.query);
                if (job.tcp) close(job.fd);
            }
        }
    }
    int terminating_signal=atomic_load(&stop_signal);
    if (terminating_signal)
        fprintf(stderr,"SmartDNS stopping: signal %d\n",terminating_signal);
    pthread_mutex_lock(&pool.mutex);
    pool.shutdown=true;
    while (pool.count) {
        struct dns_job *job=&pool.jobs[pool.start];
        free(job->query);
        if (job->tcp) close(job->fd);
        pool.start=(pool.start+1)%128; pool.count--;
    }
    pthread_cond_broadcast(&pool.ready); pthread_mutex_unlock(&pool.mutex);
    for (size_t i=0;i<started_workers;i++) {
        pthread_join(workers[i].thread,NULL); free_clone(workers[i].config);
    }
    if (control_started) pthread_join(control_thread,NULL);
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) free(ai_failures[i]);
    pthread_mutex_destroy(&pool.mutex); pthread_cond_destroy(&pool.ready);
    free_clone(inspector);
    close(udp); close(tcp); close(control); unlink(control_path); free(query); free(answer);
    hosts_free(&hosts); config_free(config); free(config);
    transport_cleanup();
    return started_workers==4 && control_started ? 0 : 1;
}
