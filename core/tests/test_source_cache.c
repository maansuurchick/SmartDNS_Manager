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

int main(void) {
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
