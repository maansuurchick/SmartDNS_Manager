/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int64_t high_water(void) {
  FILE *f = fopen("/proc/self/status", "r");
  if (!f)
    return 0;
  char line[256];
  unsigned long long value = 0;
  while (fgets(line, sizeof(line), f))
    if (sscanf(line, "VmHWM: %llu", &value) == 1)
      break;
  fclose(f);
  return (int64_t)value;
}

int m_run_task(struct manager *m, const char *path) {
  struct stat st;
  if (lstat(path, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077))
    return m_error(m, "Неверный временный запрос");
  size_t n;
  char *request = m_read(path, (20 << 20) + 4096, &n);
  if (!request)
    return -1;
  char *newline = strchr(request, '\n');
  if (!newline) {
    free(request);
    return -1;
  }
  *newline = 0;
  char method[8], target[2048];
  if (sscanf(request, "%7s %2047s", method, target) != 2) {
    free(request);
    return -1;
  }
  struct response result = {0};
  m_route(m, method, target, newline + 1, &result);
  free(request);
  J *header = json_object_new_object();
  m_num(header, "status", result.status);
  m_text(header, "type", result.type);
  m_text(header, "filename", result.filename);
  m_num(header, "peak_kib", high_water());
  const char *json =
      json_object_to_json_string_ext(header, JSON_C_TO_STRING_PLAIN);
  int failed = printf("%s\n", json) < 0 ||
               fwrite(result.body.data, 1, result.body.size, stdout) !=
                   result.body.size ||
               fflush(stdout);
  json_object_put(header);
  free(result.body.data);
  return failed ? -1 : 0;
}

int m_remote_task(struct manager *m, const char *method, const char *target,
                  const char *body, struct response *result) {
  char path[] = "/tmp/smartdns-task.XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return m_error(m, "Не удалось подготовить операцию");
  FILE *request = fdopen(fd, "w");
  if (!request) {
    close(fd);
    unlink(path);
    return -1;
  }
  bool failed =
      fprintf(request, "%s %s\n%s", method, target, body ? body : "") < 0;
  if (fclose(request))
    failed = true;
  if (failed) {
    unlink(path);
    return -1;
  }
  char executable[4096];
  ssize_t length =
      readlink("/proc/self/exe", executable, sizeof(executable) - 1);
  if (length < 0) {
    unlink(path);
    return -1;
  }
  executable[length] = 0;
  char *arguments[] = {executable,     "rpc-task", "--data",     m->dir,
                       "--dns-config", m->conf,    "--dns-init", m->init,
                       "--request",    path,       NULL};
  struct buffer output = {0};
  int code = m_exec(executable, arguments, &output, 300);
  unlink(path);
  char *newline = output.data ? strchr(output.data, '\n') : NULL;
  J *header = NULL;
  size_t header_size = 0;
  if (!code && newline && (size_t)(newline - output.data) < 2048) {
    *newline = 0;
    header = m_json_parse(output.data);
    *newline = '\n';
    header_size = (size_t)(newline - output.data) + 1;
  }
  char file[4096];
  m_path(m, file, "config.json");
  J *config = m_json_file(file);
  if (config && !m_validate(m, config)) {
    json_object_put(m->config);
    m->config = config;
  } else if (config)
    json_object_put(config);
  m_path(m, file, "state.json");
  J *state = m_json_file(file);
  if (state && json_object_is_type(state, json_type_object)) {
    json_object_put(m->state);
    m->state = state;
  } else if (state)
    json_object_put(state);
  if (header) {
    result->status = (int)m_int(header, "status");
    snprintf(result->mime, sizeof(result->mime), "%s", m_str(header, "type"));
    snprintf(result->attachment, sizeof(result->attachment), "%s",
             m_str(header, "filename"));
    result->type = result->mime;
    result->filename = *result->attachment ? result->attachment : NULL;
    m_num(m->state, "last_task_peak_kib", m_int(header, "peak_kib"));
    memmove(output.data, output.data + header_size, output.size - header_size);
    output.size -= header_size;
    output.data[output.size] = 0;
    result->body = output;
    json_object_put(header);
    if (result->status == 400) {
      m_path(m, file, "transaction.json");
      if (access(file, F_OK) == 0 && m_recover(m)) {
        free(result->body.data);
        memset(&result->body, 0, sizeof(result->body));
        return m_error(m, "Не подтверждён откат операции");
      }
    }
    return 0;
  }
  m_error(m, "Операция не завершена: %.350s",
          output.data ? output.data : "обработчик не ответил");
  free(output.data);
  m_path(m, file, "transaction.json");
  if (access(file, F_OK) == 0)
    m_recover(m);
  return -1;
}
