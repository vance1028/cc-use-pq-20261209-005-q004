#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef void (*TraceFn)(char operation, unsigned id, uintptr_t pc);
typedef int (*CollectFn)(const int *, size_t, TraceFn, unsigned);

static uint64_t now_ns(void) {
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock) != 0) {
        _Exit(22);
    }
    return (uint64_t)clock.tv_sec * UINT64_C(1000000000) + (uint64_t)clock.tv_nsec;
}

static void trace(char operation, unsigned id, uintptr_t pc) {
    printf("%c %" PRIu64 " %u %" PRIxPTR "\n", operation, now_ns(), id, pc);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        return 2;
    }
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "%s\n", dlerror());
        return 3;
    }
    CollectFn collect = (CollectFn)dlsym(library, "collect_mean");
    Dl_info info;
    if (!collect || !dladdr((void *)collect, &info)) {
        dlclose(library);
        return 4;
    }
    const int readings[] = {104, 108, 112};
    printf("M %" PRIu64 " 1 %" PRIxPTR "\n", now_ns(), (uintptr_t)info.dli_fbase);
    const int first = collect(readings, 3, trace, 10);
    const int second = collect(readings, 3, trace, 20);
    printf("U %" PRIu64 " 1 0\n", now_ns());
    if (dlclose(library) != 0) {
        return 5;
    }
    printf("VALUE %d %d\n", first, second);
    return 0;
}
