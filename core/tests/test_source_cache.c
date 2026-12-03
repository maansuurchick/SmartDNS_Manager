/* SPDX-License-Identifier: MIT */
#include <assert.h>
#define m_fetch fixture_fetch
#include "../../manager/src/operations.c"
#undef m_fetch

static int calls;
static const char hosts[] = "1.1.1.1 service.test\n";
int fixture_fetch(struct manager *m, const char *url, J *previous, bool force,
                  struct buffer *body, J **meta) {
  (void)m; (void)url;
  assert(force == (calls++ != 0));
  *meta = m_copy(previous);
  return force ? m_buffer(body, hosts, strlen(hosts)) : 0;
}

static void test_history_sample(void) {
  struct manager m = {.state = json_object_new_object()};
  assert(m_prepare_state(m.state));
  J *diff = json_object_new_object(), *added = json_object_new_array();
  m_add(diff, "added", added);
  for (int i = 0; i < 250; i++) {
    char domain[32];
    snprintf(domain, sizeof(domain), "d%d.test", i);
    json_object_array_add(added, json_object_new_string(domain));
  }
  m_num(diff, "added_count", 250);
  m_event(&m, "hosts", "ok", NULL, diff);
  assert(json_object_array_length(added) == 250);
  json_object_put(diff);
  J *event = json_object_array_get_idx(m_get(m.state, "history"), 0);
  J *saved = m_get(event, "diff"), *sample = m_get(saved, "added");
  assert(m_int(saved, "added_count") == 250 && json_object_array_length(sample) == 200);
  assert(!strcmp(json_object_get_string(json_object_array_get_idx(sample, 199)), "d199.test"));
  json_object_put(m.state);
}

int main(void) {
  test_history_sample();
  struct manager m = {0};
  strcpy(m.dir, "/tmp/sdm-source-XXXXXX");
  assert(mkdtemp(m.dir));
  char hash[65], rel[96], path[4096];
  m_hash(hosts, strlen(hosts), hash);
  snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
  m_path(&m, path, rel);
  J *previous = json_object_new_object();
  m_text(previous, "sha256", hash);
  for (int i = 0; i < 3; i++) {
    if (i == 1) assert(!m_write(path, "damaged", 7));
    if (i == 2) assert(!m_write(path, hosts, strlen(hosts)));
    calls = 0;
    bool cached = false;
    struct buffer body = {0};
    J *meta = NULL;
    assert(!fetch_hosts(&m, "https://fixture.test/list", previous, false, &body, &meta, &cached));
    assert(cached == (i == 2) && calls == (cached ? 1 : 2));
    assert(body.size == strlen(hosts) && !strcmp(body.data, hosts));
    free(body.data);
    json_object_put(meta);
  }
  json_object_put(previous);
  assert(!unlink(path));
  m_path(&m, path, "cache");
  assert(!rmdir(path) && !rmdir(m.dir));
  return 0;
}
