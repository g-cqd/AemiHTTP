/*
 * client.c — libcurl under the client benchmark's contract (not a curl process per request):
 *
 *   client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
 *
 * one JSON line out. Sequential scenarios reuse one easy handle (its connection cache); the
 * concurrent one runs c transfers at a time on a multi handle, multiplexed over HTTP/2. A libcurl
 * built without HTTP/3 exits 3 for h3 (N/A).
 */
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static long long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static long long cpu_us(void) {
    struct rusage u;
    getrusage(RUSAGE_SELF, &u);
    return (long long)(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000 + u.ru_utime.tv_usec + u.ru_stime.tv_usec;
}

static size_t count_bytes(char *data, size_t size, size_t items, void *total) {
    (void)data;
    *(long long *)total += (long long)(size * items);
    return size * items;
}

static const char *proto_arg, *ca_arg, *url_arg;

static void configure(CURL *easy, long long *bytes) {
    curl_easy_setopt(easy, CURLOPT_URL, url_arg);
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, count_bytes);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, bytes);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    long version = CURL_HTTP_VERSION_1_1;
    if (strcmp(proto_arg, "h2") == 0) version = CURL_HTTP_VERSION_2TLS;
#ifdef CURL_HTTP_VERSION_3ONLY
    if (strcmp(proto_arg, "h3") == 0) version = CURL_HTTP_VERSION_3ONLY;
#endif
    curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, version);
    if (strcmp(ca_arg, "-") != 0) curl_easy_setopt(easy, CURLOPT_CAINFO, ca_arg);
}

/* One transfer on `easy`; returns 0 on a 2xx. */
static int perform(CURL *easy) {
    if (curl_easy_perform(easy) != CURLE_OK) return 1;
    long status = 0;
    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
    return status / 100 == 2 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: client <scenario> <url> <proto> <ca.pem> <n> <c>\n");
        return 2;
    }
    const char *scenario = argv[1];
    url_arg = argv[2];
    proto_arg = argv[3];
    ca_arg = argv[4];
    long n = atol(argv[5]), c = atol(argv[6]);
    curl_global_init(CURL_GLOBAL_DEFAULT);
    const curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
    if (strcmp(proto_arg, "h3") == 0 && !(info->features & CURL_VERSION_HTTP3)) return 3;
    if (strcmp(proto_arg, "h2") == 0 && !(info->features & CURL_VERSION_HTTP2)) return 3;

    long long *samples = calloc((size_t)(n > 0 ? n : 1), sizeof(long long));
    long long bytes = 0, errors = 0, elapsed = 0, cpu = 0;
    size_t sample_count = 0;
    if (strcmp(scenario, "warm") == 0 || strcmp(scenario, "download") == 0) {
        CURL *easy = curl_easy_init();
        configure(easy, &bytes);
        long warmups = strcmp(scenario, "download") == 0 ? 1 : 100;
        for (long i = 0; i < warmups; i++) perform(easy);
        bytes = 0;
        long long cpu0 = cpu_us(), start = now_us();
        for (long i = 0; i < n; i++) {
            long long began = now_us();
            errors += perform(easy);
            samples[sample_count++] = now_us() - began;
        }
        elapsed = now_us() - start;
        cpu = cpu_us() - cpu0;
        curl_easy_cleanup(easy);
    } else if (strcmp(scenario, "concurrent") == 0) {
        CURLM *multi = curl_multi_init();
        curl_multi_setopt(multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
        curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 128L);
        CURL **handles = calloc((size_t)c, sizeof(CURL *));
        for (long i = 0; i < c; i++) {
            handles[i] = curl_easy_init();
            configure(handles[i], &bytes);
            curl_easy_setopt(handles[i], CURLOPT_PIPEWAIT, 1L);
        }
        /* Two passes: the first, unmeasured, opens the connections; the second is measured. */
        for (int pass = 0; pass < 2; pass++) {
            long started = 0, finished = 0, total = pass == 0 ? c * 4 : n;
            long long cpu0 = cpu_us(), start = now_us();
            bytes = 0;
            for (long i = 0; i < c && started < total; i++, started++) curl_multi_add_handle(multi, handles[i]);
            while (finished < total) {
                int running = 0, queued = 0;
                curl_multi_perform(multi, &running);
                CURLMsg *message;
                while ((message = curl_multi_info_read(multi, &queued)) != NULL) {
                    if (message->msg != CURLMSG_DONE) continue;
                    CURL *done = message->easy_handle;
                    long status = 0;
                    curl_easy_getinfo(done, CURLINFO_RESPONSE_CODE, &status);
                    if (message->data.result != CURLE_OK || status / 100 != 2) errors += pass;
                    curl_multi_remove_handle(multi, done);
                    finished++;
                    if (started < total) {
                        curl_multi_add_handle(multi, done);
                        started++;
                    }
                }
                if (finished < total) curl_multi_poll(multi, NULL, 0, 1000, NULL);
            }
            elapsed = now_us() - start;
            cpu = cpu_us() - cpu0;
        }
        for (long i = 0; i < c; i++) curl_easy_cleanup(handles[i]);
        curl_multi_cleanup(multi);
        free(handles);
    } else if (strcmp(scenario, "cold") == 0) {
        for (int pass = 0; pass < 2; pass++) {
            long count = pass == 0 ? 3 : n;
            long long cpu0 = cpu_us(), start = now_us();
            bytes = 0;
            for (long i = 0; i < count; i++) {
                long long began = now_us();
                CURL *easy = curl_easy_init();
                configure(easy, &bytes);
                errors += pass * perform(easy);
                curl_easy_cleanup(easy);
                if (pass == 1) samples[sample_count++] = now_us() - began;
            }
            elapsed = now_us() - start;
            cpu = cpu_us() - cpu0;
        }
    } else {
        return 2;
    }
    printf("{\"samples_us\":[");
    for (size_t i = 0; i < sample_count; i++) printf(i ? ",%lld" : "%lld", samples[i]);
    printf("],\"elapsed_us\":%lld,\"cpu_us\":%lld,\"requests\":%ld,\"bytes\":%lld,\"errors\":%lld}\n",
           elapsed, cpu, n, bytes, errors);
    free(samples);
    curl_global_cleanup();
    return 0;
}
